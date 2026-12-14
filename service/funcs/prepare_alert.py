from service.schemas import (
    AlertCve, AlertData, AlertMatch, AlertResult, CveAlertResult, CveList,
    CveRequestResult, RequestResult, SourceResult,
)
from service.funcs.find_components import finding_location, summarize_lookup


def prepare_alert(
    request_id: str, cves: list[str], discovery: dict, policy_id: int, revision: int = 1,
) -> AlertData:
    payload = CveList(cves=cves)
    results = []
    for cve in dict.fromkeys(payload.cves):
        result = discovery[cve]
        sources = {name: SourceResult.model_validate(result[name])
                   for name in ("codescoring", "cve_cna", "github", "osv") if name in result}
        issues = [f"{name}: {issue}" for name, source in sources.items() for issue in source.issues]
        results.append(AlertCve(
            cve=cve,
            codescoring_status=result["codescoring"]["status"],
            cve_cna_status=result["cve_cna"]["status"],
            issues=issues,
            matches=result["matches"],
            lookup_status=result.get("lookup_status", summarize_lookup(result)),
            sources=sources,
        ))
    return AlertData(request_id=request_id, policy_id=policy_id, revision=revision, cves=results)


def format_match(finding: dict) -> AlertMatch:
    dependency = finding["dependency"]
    language = dependency.get("language") or {}
    evidence = finding.get("evidence", [])
    def code(value):
        return value.get("pk") if isinstance(value, dict) else value
    locations = []
    for location in finding.get("locations", [finding_location(finding)]):
        parents = location.get("parents")
        locations.append({
            "files": location.get("files"),
            "relation": code(location.get("relation")),
            "environments": location.get("environments", []),
            "parents": None if parents is None else [
                {"name": parent["name"], "version": parent.get("version") or None}
                for parent in parents
            ],
            "requirement": location.get("requirement") or None,
            "match_type": code(location.get("match_type")),
        })
    reachable = {row["reachable"] for row in evidence if type(row.get("reachable")) is bool}
    return AlertMatch(
        project=finding["project"],
        component={
            "name": dependency["name"], "version": dependency.get("version") or None,
            "purl": finding.get("purl") or dependency.get("purl") or None,
            "technology": language.get("pk"),
        },
        locations=locations,
        fixed_versions=list(dict.fromkeys(row["fixed_version"] for row in evidence if row.get("fixed_version"))),
        reachable=next(iter(reachable)) if len(reachable) == 1 else None,
        sources=finding.get("sources", []),
        applicability_conditions=[{"source": row["source"], "conditions": row["conditions"]}
                                  for row in evidence if row.get("conditions")],
    )


def format_request_result(result: RequestResult) -> CveRequestResult:
    alert = None
    if result.alert is not None:
        alert = AlertResult(policy_id=result.alert.policy_id, cves=[
            CveAlertResult(cve=row.cve, lookup_status=row.lookup_status,
                           issues=row.issues, sources=row.sources,
                           matches=[format_match(finding) for finding in row.matches])
            for row in result.alert.cves
        ])
    return CveRequestResult(**result.model_dump(exclude={"alert"}), alert=alert)
