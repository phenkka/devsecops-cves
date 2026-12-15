SEVERITIES = ("info", "low", "medium", "high", "critical")


def normalize_severity(value):
    if isinstance(value, dict):
        value = value.get("pk") or value.get("name")
    if not isinstance(value, str):
        return None
    value = value.strip().lower()
    value = {"moderate": "medium", "informational": "info"}.get(value, value)
    return value if value in SEVERITIES else None


def highest_severity(values):
    known = [value for item in values if (value := normalize_severity(item)) is not None]
    return max(known, key=SEVERITIES.index) if known else None


def codescoring_severity(record):
    if not isinstance(record, dict):
        return None
    for version in (4, 3, 2):
        value = normalize_severity(record.get(f"cvss{version}_severity"))
        if value is not None:
            return value
    return None


def cna_severity(record):
    metrics = record["containers"]["cna"].get("metrics", [])
    if not isinstance(metrics, list):
        return None
    for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
        value = highest_severity(metric[key].get("baseSeverity") for metric in metrics
                                 if isinstance(metric, dict) and isinstance(metric.get(key), dict))
        if value is not None:
            return value
    return None


def advisory_severity(record, source):
    data = record if source == "github" else record.get("database_specific")
    return normalize_severity(data.get("severity")) if isinstance(data, dict) else None


def select_severity(result):
    # Prefer fresh observations; CodeScoring is the primary source within each group.
    for stale in (False, True):
        for name in ("codescoring", "cve_cna", "github", "osv"):
            source = result.get(name, {})
            value = normalize_severity(source.get("severity"))
            if value is not None and bool(source.get("stale")) == stale:
                return value, name
    return None, None
