import asyncio
import json

import httpx

from dev.mock_codescoring import create_mock_app
from service.funcs.prepare_alert import prepare_alert
from service.codescoring import CodeScoringClient
from service.funcs.utils.advisories import AdvisoryClients
from service.funcs.utils.cve_records import CveRecordClient
from service.funcs.find_components import discover_cve


def test_prepares_alert_with_correct_cve_component_project_links_from_both_sources():
    async def scenario():
        app = create_mock_app()
        cves = ["CVE-2026-40894", "CVE-2026-1234567", "CVE-2099-9999999", "CVE-2026-40894"]
        async with (
            httpx.AsyncClient(base_url="http://local.test", transport=httpx.ASGITransport(app=app),
                              headers={"Authorization": "Token test-token"}) as http,
            httpx.AsyncClient(base_url="http://source.test", transport=httpx.ASGITransport(app=app)) as source,
        ):
            cs = CodeScoringClient(http, 1)
            discovery = {cve: await discover_cve(cs, CveRecordClient(source), cve, AdvisoryClients(source, source)) for cve in dict.fromkeys(cves)}
        before = json.dumps(discovery, sort_keys=True)
        alerts = [prepare_alert(cve, row, "http://local.test/") for cve, row in discovery.items()]
        assert [row.cve for row in alerts] == list(dict.fromkeys(cves))
        first, second, empty = alerts
        match = first.matches[0]
        assert match.component.name == "opentelemetry.api"
        assert match.component.package_url == "http://local.test/cabinet/catalog/packages/715"
        assert match.project.name == "example/orders-api"
        assert match.fixed_versions == ["1.15.3"] and first.severity == "medium"
        assert second.matches[0].project.name == "example/reports-api"
        assert second.matches[0].component.package_url == "http://local.test/cabinet/catalog/packages/716"
        assert empty.lookup_status == "unconfirmed" and empty.matches == []
        assert json.dumps(discovery, sort_keys=True) == before
    asyncio.run(scenario())
