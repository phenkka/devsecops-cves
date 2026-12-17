from service.defectdojo import DefectDojoClient, DefectDojoError, DefectDojoProductError
from service.funcs.utils.domains import domains_for_regions, matched_domain
from service.funcs.utils.product_metadata import product_metadata
from service.schemas import CveAlertResult, ProjectDefectDojoResult


async def enrich_alerts(client: DefectDojoClient, alerts: list[CveAlertResult]) -> None:
    base_url = str(client.http.base_url).rstrip("/")
    projects = {}
    for alert in alerts:
        for match in alert.matches:
            name = match.project.name
            if name not in projects:
                try:
                    product = await client.find_product(name)
                except DefectDojoProductError as exc:
                    projects[name] = ("normal", ProjectDefectDojoResult(check_status="skipped", error=str(exc)))
                else:
                    product_id = product["id"]
                    metadata = product_metadata(product)
                    regions = metadata["deployed_regions"] if metadata["regions_valid"] else []
                    domains = domains_for_regions(client.domains, regions)
                    endpoints = await client.get_endpoints(product_id)
                    if metadata["issues"]:
                        raise DefectDojoError("; ".join(metadata["issues"]))
                    priority = "high" if any(matched_domain(endpoint["host"], domains) for endpoint in endpoints) else "normal"
                    projects[name] = (priority, ProjectDefectDojoResult(
                        check_status="checked",
                        endpoints_url=f"{base_url}/api/v2/endpoints/?product={product_id}",
                    ))
            match.alert_priority, match.defectdojo = projects[name]
