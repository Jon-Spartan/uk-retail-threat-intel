"""Select public evidence that can change a retail team's next action."""

import re
from datetime import datetime, timedelta, timezone

from briefings import KEV_PUBLISHER
from classification import valid_remediation

AUTHORITY_ADVISORIES = {"UK NCSC", "US CISA", "NHS England", "CERT-EU advisories"}
STOREFRONT = re.compile(r"\b(?:WordPress|Drupal|Magento|Adobe Commerce|WooCommerce|Shopify|"
                        r"point.of.sale|payment terminals?|payment gateways?|checkout)\b", re.I)
ACTIVE = re.compile(r"\b(?:active exploitation|actively exploited|under active exploitation|"
                    r"exploited in the wild)\b", re.I)
NEGATIVE = re.compile(r"\b(?:no (?:known |evidence of )?|not |without )(?:active |known )?exploitat"
                      r"|\b(?:potential|possible|unconfirmed|suspected) (?:active )?exploitation\b"
                      r"|\bnot (?:known to be )?actively exploited\b", re.I)
STATUSES = {
    "new": "New to this briefing",
    "updated": "Affected-version or vendor advisory evidence changed",
    "open": "Open follow-up",
    "last_available": "Open follow-up · earlier evidence",
}


def qualifies(publisher, title, kev_cve=None):
    return bool(kev_cve and publisher == KEV_PUBLISHER or (
        publisher in AUTHORITY_ADVISORIES and STOREFRONT.search(title)
        and ACTIVE.search(title) and not NEGATIVE.search(title)
    ))


def remediation_key(remediation):
    evidence = remediation or {}
    ranges = {tuple(sorted(row.items())) for row in evidence.get("affected_versions", [])}
    links = set(evidence.get("vendor_advisories", []))
    return ranges, links


def decision_candidates(articles, headlines, previous, period, now):
    """Carry selected weekly leads for four weeks using their original evidence date."""
    day = now.date().isoformat()
    expiry = (now.date() - timedelta(days=28)).isoformat()
    old_decisions = (previous or {}).get("decisions", {})
    previous_ids = set(previous["selection"]["facts"]) if previous else set()
    prior = {source["url"]: source for source in (previous or {}).get("sources", [])
             if source["id"] in previous_ids
             and (old_decisions.get(source["id"], {}).get("first_seen")
                  or source.get("publication_date") or day) >= expiry}
    qualified = {}
    cutoff = (now - timedelta(days=1 if period == "daily" else 7)).timestamp()
    for article in articles:
        stamp = article.get("_timestamp", 0)
        cves = article.get("cves", [])
        if (article.get("carried_forward") or len(cves) != 1
                or not qualifies(article.get("source"), article.get("title", ""), cves[0])
                or not 0 < stamp <= now.timestamp()
                or stamp < cutoff and article["url"] not in prior):
            continue

        cve = cves[0]
        remediation = next((item.get("remediation") for item in article.get("classification", {}).get("vulnerabilities", [])
                            if item["id"] == cve and item.get("evidence") == "cve_list"), None)
        qualified[article["url"]] = {
            **article,
            "publication_date": datetime.fromtimestamp(stamp, timezone.utc).date().isoformat(),
            "remediation": remediation if valid_remediation(remediation, cve) else None,
        }

    # A fresh retail advisory may appear before the CVE catalogue confirms exploitation.
    for headline in headlines:
        if qualifies(headline["source"], headline["title"]):
            qualified.setdefault(headline["url"], {**headline, "remediation": None})

    results = []
    for url, article in qualified.items():
        earlier = prior.get(url)
        old = old_decisions.get(earlier["id"], {}) if earlier else {}
        update = bool(earlier and article["remediation"]
                      and remediation_key(old.get("remediation")) != remediation_key(article["remediation"]))
        # A temporary enrichment failure cannot erase previously collected version evidence.
        if earlier and article["remediation"] is None and old.get("remediation"):
            article["remediation"] = old["remediation"]
        first = old.get("first_seen") or (earlier or {}).get("publication_date") or day
        results.append({
            **article,
            "decision": {"status": "updated" if update else "open" if earlier else "new",
                         "first_seen": first, "last_seen": day, "remediation": article["remediation"]},
        })

    if period == "weekly":
        for url, source in prior.items():
            if url in qualified or not qualifies(source["publisher"], source["title"], source["kev_cve"]):
                continue
            old = old_decisions.get(source["id"], {})
            first = old.get("first_seen") or source.get("publication_date")
            last = old.get("last_seen") or (previous["generated_at"][:10] if first else None)
            if not first or first < expiry or not last:
                continue
            cve = source["kev_cve"]
            results.append({
                "source": source["publisher"], "title": source["title"], "summary": source["excerpt"],
                "publication_date": source.get("publication_date"), "url": url,
                **({"id": "cisa-kev-" + cve.lower().replace("-", "_"), "cves": [cve]} if cve else {}),
                "decision": {"status": "last_available", "first_seen": first, "last_seen": last,
                             "remediation": old.get("remediation")},
            })

    def priority(item):
        status = item["decision"]["status"]
        return (status != "updated", status == "last_available",
                item["source"] == KEV_PUBLISHER, status != "new",
                not bool((item["decision"]["remediation"] or {}).get("affected_versions")))

    results.sort(key=priority)
    return results


def decision_items(sources, decisions):
    from briefings import operational_items

    items = operational_items(sources)
    for source in sources:
        key = source["id"]
        decision = decisions[key]
        remediation = decision["remediation"] or {}
        versions = remediation.get("affected_versions", [])
        if versions:
            ranges = []
            for row in versions[:3]:
                value = row["from"]
                if "before" in row:
                    value += " to before " + row["before"]
                elif "through" in row:
                    value += " through " + row["through"]
                ranges.append(f'{row["vendor"]} {row["product"]} {value}')
            evidence = "Affected versions listed in the CVE record include " + ", ".join(ranges) + "."
        else:
            evidence = "Affected versions are unverified in the collected evidence. Check the linked advisory for the applicable range and fix."
        if decision["status"] == "last_available":
            evidence += f' Last available evidence was checked on {decision["last_seen"]}.'
        cve = source["kev_cve"]
        if cve:
            title = source["title"]
            product = title.removeprefix(f"CISA KEV addition: {cve} in ")
            check = (f"Ask the owner or supplier whether {product} is deployed." if product != title
                     else f"Check your inventory and supplier services for systems affected by {cve}.")
        else:
            check = "Ask your storefront or payment system owner whether the named component is deployed."
        items["recommendations"][key] = f"{check} {evidence}"
    return items
