from service.schemas import AlertCve, AlertData, CveList, SourceResult
from service.funcs.find_components import summarize_lookup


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
