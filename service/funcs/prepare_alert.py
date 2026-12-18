from service.funcs.find_components import summarize_lookup
from service.funcs.utils.severity import select_severity
from service.schemas import AlertMatch, CveAlertResult


def format_match(finding: dict, codescoring_url: str) -> AlertMatch:
    dependency = finding["dependency"]
    return AlertMatch(
        project=finding["project"],
        component={
            "name": dependency["name"],
            "version": dependency.get("version") or None,
            "package_url": f"{codescoring_url}/cabinet/catalog/packages/{dependency['pk']}",
        },
        fixed_versions=list(dict.fromkeys(
            row["fixed_version"] for row in finding.get("evidence", []) if row.get("fixed_version")
        )),
    )


def prepare_alert(cve: str, discovery: dict, codescoring_url: str) -> CveAlertResult:
    codescoring_url = codescoring_url.rstrip("/")
    return CveAlertResult(
        cve=cve,
        severity=select_severity(discovery),
        lookup_status=discovery.get("lookup_status") or summarize_lookup(discovery),
        matches=[format_match(finding, codescoring_url) for finding in discovery["matches"]],
    )
