import asyncio
import json

import httpx
import pytest

from dev.mock_codescoring import create_mock_app
from service.funcs.prepare_alert import prepare_alert
from service.codescoring import CodeScoringClient
from service.funcs.utils.advisories import AdvisoryClients
from service.funcs.utils.cve_records import CveRecordClient
from service.funcs.find_components import discover_cve


REQUEST_ID = "550e8400-e29b-41d4-a716-446655440000"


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
        alert = prepare_alert(REQUEST_ID, cves, discovery, 3).model_dump(mode="json")
        assert alert["policy_id"] == 3
        assert alert["policy_status"] == "updated"
        assert [row["cve"] for row in alert["cves"]] == list(dict.fromkeys(cves))
        first, second, empty = alert["cves"]
        match = first["matches"][0]
        assert match["dependency"]["name"] == "opentelemetry.api"
        assert match["project"]["name"] == "example/orders-api"
        assert match["project"]["version_pk"] == 101
        assert match["sources"] == ["codescoring_cve", "cve_cna_purl"]
        assert second["matches"][0]["purl"] == "pkg:pypi/requests@2.31.0"
        assert second["matches"][0]["project"]["name"] == "example/reports-api"
        assert empty["matches"] == []
        assert empty["issues"] == ["cve_cna: CVE record not found"]
        assert json.dumps(discovery, sort_keys=True) == before
    asyncio.run(scenario())


def test_missing_discovery_cannot_be_marked_ready():
    with pytest.raises(KeyError):
        prepare_alert(REQUEST_ID, ["CVE-2026-40894"], {}, 3)
