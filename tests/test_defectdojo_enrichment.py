import asyncio
import httpx
import pytest
from dev.mock_defectdojo import create_mock_app
from service.defectdojo import DefectDojoClient
from service.funcs.enrich_defectdojo import enrich_alerts
from service.funcs.utils.domains import DEFAULT_PRIORITY_DOMAINS, priority_domains
from service.schemas import AlertComponent, AlertMatch, AlertProject, CveAlertResult


@pytest.mark.parametrize("metadata,expected", [
    ([], "high"),
    ([{"name": "DEPLOYED_REGIONS", "value": "не указано"}], "high"),
    ([{"name": "DEPLOYED_REGIONS", "value": "AE,SA,QA"}, {"name": "EXTERNAL", "value": "TRUE"}], "normal"),
])
def test_endpoint_lookup_uses_selected_or_default_regions_and_shares_result(metadata, expected):
    async def scenario():
        app = create_mock_app()
        app.state.products[100]["product_meta"] = metadata
        project = AlertProject(pk=1, name="example/orders-api", version_name="main")
        match = AlertMatch(project=project, component=AlertComponent(name="test", version="1.0"), fixed_versions=[])
        alerts = [CveAlertResult(cve=cve, lookup_status="confirmed", matches=[match.model_copy(deep=True)])
                  for cve in ["CVE-2026-40894", "CVE-2026-1234567"]]
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.ASGITransport(app=app),
                                     headers={"Authorization": "Token dojo-test-token"}) as http:
            await enrich_alerts(DefectDojoClient(http, priority_domains(DEFAULT_PRIORITY_DOMAINS)), alerts)
        assert all(alert.matches[0].alert_priority == expected for alert in alerts)
        assert all(alert.matches[0].defectdojo.endpoints_url == "http://dojo.test/api/v2/endpoints/?product=100"
                   for alert in alerts)
        assert [path for _, path, _ in app.state.requests] == ["/api/v2/products/", "/api/v2/endpoints/"]
    asyncio.run(scenario())


def test_missing_product_is_included_as_skip_without_stopping_alert():
    async def scenario():
        app = create_mock_app()
        project = AlertProject(pk=1, name="example/missing", version_name="main")
        match = AlertMatch(project=project, component=AlertComponent(name="test", version=None), fixed_versions=[])
        alerts = [CveAlertResult(cve="CVE-2026-40894", lookup_status="confirmed", matches=[match])]
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.ASGITransport(app=app),
                                     headers={"Authorization": "Token dojo-test-token"}) as http:
            await enrich_alerts(DefectDojoClient(http), alerts)
        assert match.alert_priority == "normal" and match.defectdojo.check_status == "skipped"
        assert "Product not found" in match.defectdojo.error
    asyncio.run(scenario())
