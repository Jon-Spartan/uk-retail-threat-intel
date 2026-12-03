"""Collect public headlines independently of the vulnerability dataset."""

import json
import re
import unicodedata
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from html import unescape
from pathlib import Path
from urllib.parse import urlsplit

from briefings import utc_time
from headline_health import observe, validate_observation
from operations import atomic_write, record_id
from public_urls import validated_http_url


FILENAME = "official_updates.json"
RETENTION = timedelta(days=30)
PER_SOURCE_LIMIT = 8
FEED_HEADERS = {"User-Agent": "UK Retail Threat Intelligence (public headline collector)"}
PREVIOUS_SOURCES = {"ncsc", "cisa"}
SOURCES = {
    "ncsc": ("www.ncsc.gov.uk", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
             r"/(?:news|blogs|guidance|report)/[a-z0-9-]+"),
    "cisa": ("www.cisa.gov", "https://www.cisa.gov/cybersecurity-advisories/all.xml",
             r"/news-events/(?:alerts/[0-9]{4}/[0-9]{2}/[0-9]{2}|cybersecurity-advisories)/[a-z0-9-]+"),
    "cert_eu_advisories": ("cert.europa.eu", "https://cert.europa.eu/publications/security-advisories-rss",
                           r"/publications/security-advisories/[0-9]{4}-[0-9]{3}"),
    "cert_eu_briefs": ("cert.europa.eu", "https://cert.europa.eu/publications/threat-intelligence-rss",
                       r"/publications/threat-intelligence/cb[0-9]{2}-[0-9]{2}"),
}
LEGACY_SOURCES = frozenset(SOURCES)
GOV_NEWS = "https://www.gov.uk/search/news-and-communications.atom?keywords=cyber&organisations%5B%5D="
GOV_ARTICLE = r"/government/(?:news|publications|speeches|consultations)/[a-z0-9-]+"
SOURCES.update({
    "nhs_cyber": ("digital.nhs.uk", "https://digital.nhs.uk/feed/cyber-alerts-feed.xml",
                  r"/cyber-alerts/[0-9]{4}/cc-[0-9]+"),
    "moj_cyber": ("www.gov.uk", GOV_NEWS + "ministry-of-justice", GOV_ARTICLE),
    "treasury_cyber": ("www.gov.uk", GOV_NEWS + "hm-treasury", GOV_ARTICLE),
})
DEPARTMENTAL_SOURCES = {key for key, (_, feed, _) in SOURCES.items() if feed.startswith(GOV_NEWS)}
PREVIOUS_WITH_DEPARTMENTS = frozenset(SOURCES)
SOURCES["dsit_cyber"] = ("www.gov.uk", GOV_NEWS + "department-for-science-innovation-and-technology", GOV_ARTICLE)
DEPARTMENTAL_SOURCES.add("dsit_cyber")
GOV_CYBER = re.compile(
    r"\b(?:cyber(?:security|crime|attack| resilience)?|ransomware|phishing|data breach(?:es)?|operational resilience)\b",
    re.IGNORECASE,
)
KEV_ANNOUNCEMENT = re.compile(r"known[- ]exploited[- ]vulnerabilit|\bkev\b", re.IGNORECASE)


def story_url(source, value):
    if not validated_http_url(value):
        return None
    host, _, pattern = SOURCES[source]
    parsed = urlsplit(value)
    path = parsed.path.rstrip("/")
    if (parsed.scheme != "https" or parsed.netloc.lower() not in {host, host.removeprefix("www.")}
            or not re.fullmatch(pattern, path) or (source == "cisa" and KEV_ANNOUNCEMENT.search(path))):
        return None
    return f"https://{host}{path}"


def valid_title(title):
    return (isinstance(title, str) and 0 < len(title) <= 240 and title == " ".join(title.split())
            and not any(char in "<>" or unicodedata.category(char).startswith("C") for char in title))


def story_order(story):
    return utc_time(story["published_at"]), story["id"]


def validate_updates(document, *, restoring=False):
    if not isinstance(document, dict) or set(document) not in ({"checked_at", "sources", "stories"},
            {"checked_at", "sources", "stories", "observations"}):
        raise ValueError("Invalid official updates document.")
    checked = utc_time(document["checked_at"])
    states, stories = document["sources"], document["stories"]
    if (not checked or not isinstance(states, dict)
            or (states.keys() != SOURCES.keys() and states.keys() != LEGACY_SOURCES and states.keys() != PREVIOUS_WITH_DEPARTMENTS
                and not (restoring and states.keys() == PREVIOUS_SOURCES))
            or any(state not in ("current", "unavailable") for state in states.values())
            or not isinstance(stories, list) or len(stories) > len(states) * PER_SOURCE_LIMIT):
        raise ValueError("Invalid official updates coverage.")
    if "observations" in document:
        observations = document["observations"]
        if not isinstance(observations, dict) or observations.keys() != states.keys():
            raise ValueError("Invalid official source observations.")
        for key, row in observations.items():
            validate_observation(row, checked, states[key] == "current")
    ids = set()
    counts = dict.fromkeys(SOURCES, 0)
    for story in stories:
        if not isinstance(story, dict) or set(story) != {"id", "source", "title", "url", "published_at"}:
            raise ValueError("Invalid official story fields.")
        source, url = story["source"], story["url"]
        published = utc_time(story["published_at"])
        if (not isinstance(source, str) or source not in states or not url or story_url(source, url) != url
                or story["id"] != record_id(url) or story["id"] in ids or not valid_title(story["title"])
                or (source == "cisa" and KEV_ANNOUNCEMENT.search(story["title"]))
                or not published or not checked - RETENTION <= published <= checked):
            raise ValueError("Invalid official story.")
        ids.add(story["id"])
        counts[source] += 1
    if max(counts.values()) > PER_SOURCE_LIMIT or stories != sorted(stories, key=story_order, reverse=True):
        raise ValueError("Invalid official story count or order.")


def publication_time(source, entry):
    if source.startswith("cert_eu_"):
        raw = entry.get("published") or entry.get("updated") or ""
        # CERT-EU uses CET and CEST in RSS. Supply the corresponding numeric UTC offset.
        local = re.search(r" (CET|CEST)$", raw)
        if local:
            offset = {"CET": "+0100", "CEST": "+0200"}[local[1]]
            return parsedate_to_datetime(raw[:local.start(1)] + offset).astimezone(timezone.utc)
    date = entry.get("published_parsed") or entry.get("updated_parsed")
    return datetime(*date[:6], tzinfo=timezone.utc) if date else None


def parse_stories(source, body, checked, observation=None):
    import feedparser

    parsed = feedparser.parse(body)
    if parsed.bozo or not parsed.version:
        raise ValueError("Unusable official feed.")
    stories = {}
    newest = None
    duplicates = 0
    for raw_entry in parsed.entries:
        entry = dict(raw_entry)
        try:
            published = publication_time(source, entry)
        except (ValueError, OverflowError):
            continue
        if published and published <= checked and (newest is None or published > newest):
            newest = published
        url = story_url(source, (entry.get("link") or "").strip())
        title = " ".join(unescape(entry.get("title", "")).split())
        if (not url or not valid_title(title)
                or (source == "cisa" and KEV_ANNOUNCEMENT.search(title))):
            continue
        if source in DEPARTMENTAL_SOURCES:
            summary = re.sub(r"<[^>]*>", " ", unescape(entry.get("summary", "")[:4000]))
            if not GOV_CYBER.search(f"{title} {summary}"):
                continue
        if published and checked - RETENTION <= published <= checked:
            story = {"id": record_id(url), "source": source, "title": title, "url": url,
                     "published_at": published.isoformat()}
            duplicates += url in stories
            if url not in stories or story_order(story) > story_order(stories[url]):
                stories[url] = story
    selected = sorted(stories.values(), key=story_order, reverse=True)[:PER_SOURCE_LIMIT]
    if observation is not None:
        observation.update(observe({}, checked, received=len(parsed.entries), accepted=len(selected),
                                   duplicates=duplicates, newest=newest))
    return selected


def refresh_updates(path, checked=None):
    from requests import RequestException

    from feed_transport import download_source

    checked = checked or datetime.now(timezone.utc).replace(microsecond=0)
    prior = []
    previous = {}
    if path.exists():
        previous = json.loads(path.read_text(encoding="utf-8"))
        validate_updates(previous, restoring=True)
        prior = previous["stories"]

    states, stories, observations = {}, [], {}
    for source, (_, feed, _) in SOURCES.items():
        observation = observations[source] = {}
        try:
            stories.extend(parse_stories(source, download_source(feed, headers=FEED_HEADERS, retry=True),
                                         checked, observation))
        except (RequestException, ValueError, OverflowError):
            states[source] = "unavailable"
            observation.update(observe(previous.get("observations", {}).get(source, {}), checked,
                                       reason="Feed request or parsing failed"))
            stories.extend(story for story in prior if story["source"] == source
                           and checked - RETENTION <= utc_time(story["published_at"]) <= checked)
            print(f"Official feed unavailable: {source}.")
        else:
            states[source] = "current"

    # Departmental feeds can cite the same GOV.UK page. Keep one canonical record.
    unique = {}
    for story in sorted(stories, key=lambda item: states[item["source"]] != "current"):
        if story["id"] in unique and states[story["source"]] == "current":
            observations[story["source"]]["accepted"] -= 1
            observations[story["source"]]["deduplicated"] += 1
        unique.setdefault(story["id"], story)
    document = {"checked_at": checked.isoformat(), "sources": states, "observations": observations,
                "stories": sorted(unique.values(), key=story_order, reverse=True)}
    validate_updates(document)
    atomic_write(path, json.dumps(document, ensure_ascii=False, indent=2) + "\n")


if __name__ == "__main__":
    refresh_updates(Path("data") / FILENAME)
