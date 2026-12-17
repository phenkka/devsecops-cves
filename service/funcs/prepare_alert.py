from service.funcs.find_components import summarize_lookup
from service.funcs.utils.severity import select_severity
from service.schemas import AlertMatch, CveAlertResult


def format_match(finding: dict) -> AlertMatch:
    dependency = finding["dependency"]
    return AlertMatch(
        project=finding["project"],
        component={"name": dependency["name"], "version": dependency.get("version") or None},
        fixed_versions=list(dict.fromkeys(
            row["fixed_version"] for row in finding.get("evidence", []) if row.get("fixed_version")
        )),
    )


def prepare_alert(cve: str, discovery: dict) -> CveAlertResult:
    return CveAlertResult(
        cve=cve,
        severity=select_severity(discovery),
        lookup_status=discovery.get("lookup_status") or summarize_lookup(discovery),
        matches=[format_match(finding) for finding in discovery["matches"]],
    )
