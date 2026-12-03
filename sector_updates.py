"""Classify approved public headlines as retail monitoring leads."""

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from briefings import monitoring_topic, utc_time
from official_updates import FILENAME as OFFICIAL, refresh_updates, story_url, valid_title, validate_updates
from operations import atomic_write
from press_updates import FILENAME as PRESS, https_path, refresh_press, validate_press, valid_research

FILENAME = "sector_updates.json"
PUBLISHERS = {
    "ncsc": "UK NCSC", "cisa": "US CISA", "cert_eu_advisories": "CERT-EU advisories",
    "cert_eu_briefs": "CERT-EU cyber briefs", "nhs_cyber": "NHS England",
    "moj_cyber": "Ministry of Justice", "treasury_cyber": "HM Treasury",
    "sans": "SANS Internet Storm Center", "dsit_cyber": "Department for Science Innovation and Technology",
}
FUNCTIONS = {
    "ecommerce": r"\be[ -]?commerce\b|\bonline shop(?:ping|s)?\b|\bcheckout\b",
    "payments": r"\b(?:payments?|payment cards?|point[ -]of[ -]sale|skimming)\b",
    "physical_stores": r"\b(?:retail(?:ers?|ing)?|supermarkets?|high street)\b",
    "supply_chain": r"\b(?:supply[ -]chains?|suppliers?|third[ -]party compromise|outsourced IT|managed service providers?)\b",
    "logistics": r"\b(?:logistics|warehous(?:e|es|ing)|couriers?|parcel delivery|freight)\b",
}
UK = re.compile(r"\b(?:UK|United Kingdom|British|England|Scotland|Wales|Northern Ireland)\b", re.I)
CYBER = re.compile(r"\b(?:cyber[ -]?(?:security|crime|attacks?|resilience)?|ransomware|fraud|"
                   r"security|phishing|breach|vulnerabilit(?:y|ies)|exploit\w*|skimming|malware)\b", re.I)


def read(path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def classify(official, press):
    rows = []
    for item in (official or {}).get("stories", []) + (press or {}).get("stories", []):
        source = item["source"]
        if source not in PUBLISHERS:
            continue
        title = item["title"]
        functions = [name for name, pattern in FUNCTIONS.items() if re.search(pattern, title, re.I)]
        if not functions or not CYBER.search(title):
            continue
        date = item.get("published_at", item.get("date"))
        rows.append({
            "id": item["id"], "title": title, "publisher": PUBLISHERS[source],
            "url": item["url"], "date": date[:10], "functions": functions,
            "uk_context": bool(UK.search(title)),
        })
    return sorted(rows, key=lambda row: (row["uk_context"], row["date"], row["id"]), reverse=True)


def approved_citation(source):
    title, url, publisher = (source[key] for key in ("title", "url", "publisher"))
    if source["excerpt"] or not valid_title(title):
        return False
    for name, label in PUBLISHERS.items():
        if label != publisher:
            continue
        if name == "sans":
            parts = https_path(url)
            return bool(parts and parts.hostname == "isc.sans.edu"
                        and re.fullmatch(r"/diary/[0-9]+", parts.path) and valid_research(title))
        return story_url(name, url) == url
    return False


def available_headlines(directory, now):
    official, press = read(directory / OFFICIAL), read(directory / PRESS)
    stories = [item for item in (official or {}).get("stories", [])
               if official["sources"][item["source"]] == "current"
               and utc_time(item["published_at"]) <= now]
    if press and press["research"] == "current":
        stories.extend(item for item in press["stories"]
                       if item["source"] == "sans" and item["date"] <= now.date().isoformat())
    return list({item["id"]: item for item in stories}.values())


def headline_date(item):
    return item.get("published_at", item.get("date"))[:10]


def headline_key(item):
    title = re.sub(r"^(?:CC-\d+|\d{4}-\d{3}):?\s*-?\s*", "", item["title"], flags=re.I)
    return " ".join(re.findall(r"\w+", title.casefold()))


def briefing_headlines(directory, period, now):
    sector_ids = {row["id"] for row in (read(directory / FILENAME) or {}).get("records", [])}
    days = 1 if period == "daily" else 6
    cutoff = now - timedelta(days=1 if period == "daily" else 7)
    date_only_cutoff = (now - timedelta(days=days)).date().isoformat()
    recent = [item for item in available_headlines(directory, now)
              if (utc_time(item["published_at"]) >= cutoff if "published_at" in item
                  else item["date"] >= date_only_cutoff)]
    def priority(item):
        topic = monitoring_topic(item["title"])
        topic_name = topic[1] if topic else ""
        retail_focus = item["id"] in sector_ids or topic_name in {
            "Online storefronts", "Suppliers and logistics", "Payments",
        }
        return (retail_focus, bool(topic), item.get("published_at", item.get("date")), item["id"])

    recent.sort(key=priority, reverse=True)
    seen = set()
    headlines = []
    for item in recent:
        key = headline_key(item)
        if key in seen:
            continue
        seen.add(key)
        headlines.append({"title": item["title"], "source": PUBLISHERS[item["source"]],
                          "url": item["url"], "publication_date": headline_date(item)})
    return headlines


def weekly_headline_topics(directory, now):
    cutoff = (now.date() - timedelta(days=6)).isoformat()
    previous = (now.date() - timedelta(days=13)).isoformat()
    observed = set()
    counts = {}
    for item in available_headlines(directory, now):
        day = headline_date(item)
        topic = monitoring_topic(item["title"])
        window = int(day < cutoff)
        key = (window, headline_key(item))
        if day < previous or topic is None or key in observed:
            continue
        observed.add(key)
        counts.setdefault(topic[1], [0, 0])[window] += 1
    return counts


def build(directory, checked=None, previous_ids=()):
    checked = checked or datetime.now(timezone.utc)
    official, press = read(directory / OFFICIAL), read(directory / PRESS)
    validate_updates(official, restoring=True)
    validate_press(press, restoring=True)
    prior = read(directory / FILENAME) or {}
    current = {item["id"] for item in official["stories"] + press["stories"]}
    previous = set(prior.get("headline_ids", previous_ids))
    last_new = checked.isoformat() if current - previous else prior.get("last_new_at")
    document = {
        "checked_at": checked.isoformat(),
        "last_new_at": last_new,
        "headline_ids": sorted(current),
        "records": classify(official, press),
    }
    atomic_write(directory / FILENAME, json.dumps(document, ensure_ascii=False, indent=2) + "\n")


def validate(document, official, press):
    if not isinstance(document, dict) or set(document) != {"checked_at", "last_new_at", "headline_ids", "records"}:
        raise ValueError("Invalid sector update document.")
    checked = utc_time(document["checked_at"])
    discovered = utc_time(document["last_new_at"])
    if (not checked or (document["last_new_at"] is not None and (not discovered or discovered > checked))
            or not official or not press
            or any(utc_time(item["checked_at"]) > checked for item in (official, press))
            or document["headline_ids"] != sorted({item["id"] for item in official["stories"] + press["stories"]})
            or document["records"] != classify(official, press)):
        raise ValueError("Sector updates do not match the validated headlines.")


def collect(directory):
    previous_ids = {story["id"] for name in (OFFICIAL, PRESS)
                    for story in (read(directory / name) or {}).get("stories", [])}
    refresh_updates(directory / OFFICIAL)
    refresh_press(directory / PRESS, automated=True)
    build(directory, previous_ids=previous_ids)


if __name__ == "__main__":
    collect(Path("data"))
