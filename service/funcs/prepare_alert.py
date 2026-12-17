from service.schemas import (
    AlertCve, AlertData, AlertMatch, AlertResult, CveAlertResult, CveList,
    CveRequestResult, RequestResult, SourceResult, DefectDojoSummary, ProjectDefectDojoResult,
)
from service.funcs.find_components import finding_location, summarize_lookup
from service.funcs.utils.severity import select_severity
from service.funcs.utils.result_links import defectdojo_origin, endpoint_domains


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
        severity, severity_source = select_severity(result)
        results.append(AlertCve(
            cve=cve, severity=severity, severity_source=severity_source,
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


def _project_check_status(project, enrichment, revision):
    if project.status != "skipped" and (
        enrichment.revision != revision or (project.stale and enrichment.status == "pending")
    ):
        return "pending"
    return project.status


def format_request_result(result: RequestResult) -> CveRequestResult:
    enrichment = result.defectdojo
    base_url = defectdojo_origin(enrichment.base_url if enrichment else None)
    projects = {(row.project_id, row.project_name): row for row in enrichment.projects} if enrichment else {}
    alert = None
    if result.alert is not None:
        cves = []
        for row in result.alert.cves:
            matches = [format_match(finding) for finding in row.matches]
            for match in matches:
                project = projects.get((match.project.pk, match.project.name))
                match.defectdojo.check_status = "pending" if enrichment else "disabled"
                if project is None:
                    continue
                match.alert_priority = project.priority
                match.alert_priority_reasons = project.priority_reasons
                match.external = project.external
                match.deployed_regions = project.deployed_regions
                previous_revision = enrichment.revision != result.revision
                check_status = _project_check_status(project, enrichment, result.revision)
                pending = check_status == "pending"
                domains = endpoint_domains(project, base_url)
                match.defectdojo = ProjectDefectDojoResult(
                    product_id=project.product_id,
                    product_url=f"{base_url}/product/{project.product_id}" if base_url and project.product_id else None,
                    check_status=check_status,
                    checked_at=project.checked_at,
                    using_previous_result=project.stale or previous_revision,
                    metadata_status=project.metadata_status,
                    endpoints_status=project.endpoints_status,
                    metadata_using_previous_result=project.metadata_stale or pending,
                    endpoints_using_previous_result=project.endpoints_stale or pending,
                    total_endpoint_count=project.endpoint_count,
                    matching_endpoint_count=sum(domain["endpoint_count"] for domain in domains),
                    matching_domains=domains, error=project.error,
                )
            cves.append(CveAlertResult(
                cve=row.cve, severity=row.severity, severity_source=row.severity_source,
                lookup_status=row.lookup_status, issues=row.issues, sources=row.sources, matches=matches,
            ))
        alert = AlertResult(policy_id=result.alert.policy_id, cves=cves)
    summary = None
    if enrichment is not None:
        project_count = len(set(projects) | {
            (finding["project"]["pk"], finding["project"]["name"])
            for row in result.alert.cves for finding in row.matches
        }) if result.alert else len(projects)
        states = [_project_check_status(row, enrichment, result.revision) for row in enrichment.projects]
        summary = DefectDojoSummary(
            status=enrichment.status, project_count=project_count,
            pending_project_count=project_count - len(states) + states.count("pending"),
            checked_project_count=states.count("checked"),
            error_project_count=states.count("error"),
            skipped_project_count=states.count("skipped"),
            updated_at=enrichment.updated_at, next_retry_at=enrichment.next_retry_at,
        )
    return CveRequestResult(**result.model_dump(exclude={"alert", "defectdojo"}), alert=alert, defectdojo=summary)
