"""Count feed decisions while keeping publication dates separate from check times."""

from briefings import utc_time


def observe(previous, checked, *, received=0, accepted=0, duplicates=0, newest=None, reason=None):
    return {
        "retrieved": received, "accepted": accepted, "deduplicated": duplicates,
        "rejected": received - accepted - duplicates,
        "newest": newest.isoformat() if newest else previous.get("newest") if reason else None,
        "last_success_at": previous.get("last_success_at") if reason else checked.isoformat(),
        "reason": reason,
    }


def validate_observation(row, checked, successful, *, limit=100000):
    fields = {"retrieved", "accepted", "deduplicated", "rejected", "newest", "last_success_at", "reason"}
    counts = ("retrieved", "accepted", "rejected", "deduplicated")
    if (not isinstance(row, dict) or set(row) != fields
            or any(type(row[key]) is not int or not 0 <= row[key] <= limit for key in counts)
            or row["retrieved"] != sum(row[key] for key in counts[1:])
            or any(row[key] is not None and not (utc_time(row[key]) and utc_time(row[key]) <= checked)
                   for key in ("newest", "last_success_at"))
            or (successful and (row["reason"] is not None or utc_time(row["last_success_at"]) != checked))
            or (not successful and (row["reason"] != "Feed request or parsing failed" or row["retrieved"]))):
        raise ValueError("Invalid source observation.")
