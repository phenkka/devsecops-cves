import asyncio
from copy import deepcopy
import json
from pathlib import Path
from unittest.mock import AsyncMock
import httpx
import pytest
from dev.mock_defectdojo import create_mock_app
from service.defectdojo import DefectDojoClient, DefectDojoError, DefectDojoProductError, ProjectTarget, create_defectdojo_client
from service.funcs.prepare_alert import prepare_alert
from service.funcs.send_defectdojo import finding_body, finding_groups


TARGET = ProjectTarget(product_id=100, engagement_id=1000, test_id=10000)

def sample_alert(request_id="550e8400-e29b-41d4-a716-446655440000"):
    fixture = json.loads((Path(__file__).parents[1]/"dev/discovery.json").read_text())
    from service.funcs.find_components import normalize_finding
    finding = normalize_finding(fixture["findings"][0])
    finding["purl"] = fixture["packages"][0]["purl"]
    discovery = {"CVE-2026-40894": {"codescoring": {"status": "found"},
                                   "cve_cna": {"status": "not_found"}, "matches": [finding]}}
    return prepare_alert(request_id, list(discovery), discovery, 1)


def body():
    matches = next(iter(finding_groups(sample_alert()).values()))
    return finding_body("CVE-2026-40894", matches, "http://codescoring.test", TARGET.test_id)


def test_body_contains_cve_coordinates_location_and_no_invented_line_or_fix():
    result = body()
    assert result["vulnerability_ids"] == [{"vulnerability_id": "CVE-2026-40894"}]
    assert result["component_name"] == "opentelemetry.api" and result["component_version"] == "1.9.0"
    assert result["severity"] == "Medium" and result["numerical_severity"] == "S2"
    assert "pkg:nuget/opentelemetry.api@1.9.0" in result["description"]
    assert "/app/bom.json" in result["description"] and "example/orders-api" in result["description"]
    assert "1.15.3" in result["mitigation"]
    assert result["file_path"] == "/app/bom.json"
    assert "line" not in result and "active" not in result and "verified" not in result


def test_identity_ignores_request_uuid_and_project_commit_but_distinguishes_project_component_and_cve():
    alert = sample_alert()
    matches = next(iter(finding_groups(alert).values()))
    first = finding_body("CVE-2026-40894", matches, "http://codescoring.test", 10000)
    matches[0]["project"].update(version_pk=999, version_name="new-commit")
    assert finding_body("CVE-2026-40894", matches, "http://codescoring.test/", 10000)["unique_id_from_tool"] == first["unique_id_from_tool"]
    assert finding_body("CVE-2024-3094", matches, "http://codescoring.test", 10000)["unique_id_from_tool"] != first["unique_id_from_tool"]
    assert finding_body("CVE-2026-40894", matches, "http://other-cs.test", 10000)["unique_id_from_tool"] != first["unique_id_from_tool"]
    assert finding_body("CVE-2026-40894", matches, "http://codescoring.test", 20000)["unique_id_from_tool"] != first["unique_id_from_tool"]


def test_same_component_across_project_versions_is_one_card_with_all_locations():
    alert = sample_alert()
    copy = deepcopy(alert.cves[0].matches[0])
    copy["project"].update(version_pk=202, version_name="feature")
    alert.cves[0].matches.append(copy)
    groups = finding_groups(alert)
    assert len(groups) == 1
    result = finding_body(alert.cves[0].cve, next(iter(groups.values())), "http://codescoring.test", 10000)
    assert '"main"' in result["description"] and '"feature"' in result["description"]


def test_unknown_severity_does_not_get_silently_marked_info():
    matches = next(iter(finding_groups(sample_alert()).values()))
    matches[0]["evidence"][0]["severity"] = None
    with pytest.raises(DefectDojoError, match="Severity is unknown"):
        finding_body("CVE-2026-40894", matches, "http://codescoring.test", 10000)


def test_create_then_update_preserves_manual_triage_and_finding_id():
    async def scenario():
        app = create_mock_app()
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.ASGITransport(app=app),
                                     headers={"Authorization": "Token dojo-test-token"}) as http:
            client = DefectDojoClient(http)
            test_type = await client.validate_target(TARGET, "example/orders-api")
            ensure_owned = AsyncMock()
            finding_id = await client.upsert_finding(TARGET, body(), test_type, ensure_owned)
            app.state.findings[finding_id].update(active=False, verified=True, false_p=True, risk_accepted=True)
            changed = {**body(), "description": "Updated location"}
            repeated_id = await client.upsert_finding(TARGET, changed, test_type, ensure_owned)
            assert repeated_id == finding_id and len(app.state.findings) == 1
            row = app.state.findings[finding_id]
            assert row["test"] == TARGET.test_id and row["description"] == "Updated location"
            assert row["active"] is False and row["verified"] is True and row["false_p"] and row["risk_accepted"]
            assert app.state.writes[0][1]["verified"] is False
            assert all(key not in app.state.writes[-1][1] for key in ("active", "verified", "false_p", "risk_accepted"))
            assert ensure_owned.await_count == 2
    asyncio.run(scenario())


@pytest.mark.parametrize("field,value", [("engagement", 2000), ("test_type", None)])
def test_wrong_target_chain_is_rejected(field, value):
    async def scenario():
        app = create_mock_app()
        app.state.tests[10000][field] = value
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.ASGITransport(app=app),
                                     headers={"Authorization": "Token dojo-test-token"}) as http:
            with pytest.raises(DefectDojoError):
                await DefectDojoClient(http).validate_target(TARGET, "example/orders-api")
        assert app.state.writes == []
    asyncio.run(scenario())


def test_wrong_product_is_rejected():
    async def scenario():
        app = create_mock_app()
        app.state.engagements[1000]["product"] = 200
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.ASGITransport(app=app),
                                     headers={"Authorization": "Token dojo-test-token"}) as http:
            with pytest.raises(DefectDojoError):
                await DefectDojoClient(http).validate_target(TARGET, "example/orders-api")
    asyncio.run(scenario())


def test_duplicate_integration_ids_do_not_cause_arbitrary_patch():
    async def scenario():
        app = create_mock_app()
        for identifier in (1, 2):
            app.state.findings[identifier] = {"id": identifier, "test": 10000, **body()}
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.ASGITransport(app=app),
                                     headers={"Authorization": "Token dojo-test-token"}) as http:
            with pytest.raises(DefectDojoError, match="Multiple exact matches"):
                await DefectDojoClient(http).upsert_finding(TARGET, body(), 1, AsyncMock())
        assert app.state.writes == []
    asyncio.run(scenario())


def test_pagination_never_forwards_token_to_next_url_host():
    seen = []
    def handler(request):
        seen.append(request)
        assert request.url.host == "dojo.test" and request.url.params["test"] == "10000"
        if request.url.params["offset"] == "0":
            return httpx.Response(200, json={"count": 101, "next": "https://unrelated.test/other?offset=100", "results": [{"id": n, "test": 999, "unique_id_from_tool": "wrong"} for n in range(100)]})
        return httpx.Response(200, json={"count": 101, "next": None, "results": [{"id": 2, "test": 10000, "unique_id_from_tool": "expected"}]})
    async def scenario():
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.MockTransport(handler)) as http:
            assert (await DefectDojoClient(http).find_finding(10000, "expected"))["id"] == 2
    asyncio.run(scenario())
    assert len(seen) == 2


@pytest.mark.parametrize("reply", [[], {"count": 1, "results": []}, {"count": 1, "next": None, "results": []}, {"count": 1, "next": "?offset=0", "results": [{}]}])
def test_invalid_finding_search_is_not_treated_as_not_found(reply):
    async def scenario():
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.MockTransport(lambda r: httpx.Response(200, json=reply))) as http:
            with pytest.raises(DefectDojoError):
                await DefectDojoClient(http).find_finding(10000, "expected")
    asyncio.run(scenario())


def test_disabled_integration_needs_no_dd_credentials(monkeypatch):
    monkeypatch.setenv("DEFECTDOJO_ENABLED", "false")
    monkeypatch.delenv("DEFECTDOJO_URL", raising=False)
    monkeypatch.delenv("DEFECTDOJO_TOKEN", raising=False)
    async def scenario():
        async with create_defectdojo_client() as client:
            assert client is None
    asyncio.run(scenario())


@pytest.mark.parametrize("url", ["", "ftp://dojo.test", "http://user:password@dojo.test", "http://dojo.test/api/v2/", "http://dojo.test?key=value"])
def test_invalid_url_is_rejected_before_network(monkeypatch, url):
    monkeypatch.setenv("DEFECTDOJO_ENABLED", "true")
    monkeypatch.setenv("DEFECTDOJO_URL", url)
    monkeypatch.setenv("DEFECTDOJO_TOKEN", "test-token")
    async def scenario():
        with pytest.raises(ValueError):
            async with create_defectdojo_client():
                pass
    asyncio.run(scenario())


@pytest.mark.parametrize("label,expected", [("MODERATE", "Medium"), ("CRITICAL", "Critical"), ("UNKNOWN", None), (None, None)])
def test_source_severity_labels_are_explicit(label, expected):
    from service.funcs.find_components import severity_label
    assert severity_label(label) == expected


@pytest.mark.parametrize("status", [400, 401, 403, 404, 429, 500, 503])
def test_http_errors_do_not_become_success_or_trigger_a_write(status):
    seen = []
    def respond(request):
        seen.append(request.method)
        return httpx.Response(status, json={"detail": "synthetic failure"})
    async def scenario():
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.MockTransport(respond)) as http:
            with pytest.raises(httpx.HTTPStatusError):
                await DefectDojoClient(http).upsert_finding(TARGET, body(), 1, AsyncMock())
    asyncio.run(scenario())
    assert seen == ["GET"]


@pytest.mark.parametrize("reply", [httpx.Response(200, text="<html>login</html>"),
                                  httpx.Response(200, json=[]), httpx.Response(204)])
def test_success_status_with_wrong_payload_is_rejected(reply):
    async def scenario():
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.MockTransport(lambda request: reply)) as http:
            with pytest.raises(DefectDojoError):
                await DefectDojoClient(http).validate_target(TARGET, "example/orders-api")
    asyncio.run(scenario())


@pytest.mark.parametrize("changes", [{"id": True}, {"id": "1"}, {"test": "10000"},
                                     {"test": 20000}, {"unique_id_from_tool": "different"}])
def test_write_is_not_reported_successful_without_exact_placement_confirmation(changes):
    def respond(request):
        payload = {**body(), "id": 1, "test": 10000}
        if request.method == "POST":
            return httpx.Response(201, json=payload)
        if request.url.path == "/api/v2/findings/":
            return httpx.Response(200, json={"count": 0, "results": [], "next": None})
        return httpx.Response(200, json={**payload, **changes})
    async def scenario():
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.MockTransport(respond)) as http:
            with pytest.raises(DefectDojoError, match="placement was not confirmed"):
                await DefectDojoClient(http).upsert_finding(TARGET, body(), 1, AsyncMock())
    asyncio.run(scenario())


def test_factory_uses_the_same_client_with_auth_tls_and_no_redirects(monkeypatch):
    monkeypatch.setenv("DEFECTDOJO_ENABLED", "true")
    monkeypatch.setenv("DEFECTDOJO_URL", "http://dojo.test")
    monkeypatch.setenv("DEFECTDOJO_TOKEN", "test-token")
    seen = []
    original = httpx.AsyncClient
    def respond(request):
        seen.append(request)
        return httpx.Response(302, headers={"Location": "https://different.test/login"})
    def client_factory(**kwargs):
        assert kwargs["follow_redirects"] is False and kwargs["trust_env"] is False
        assert kwargs.get("verify", True) is True
        return original(**kwargs, transport=httpx.MockTransport(respond))
    monkeypatch.setattr("service.defectdojo.httpx.AsyncClient", client_factory)
    async def scenario():
        async with create_defectdojo_client() as client:
            assert type(client) is DefectDojoClient
            with pytest.raises(httpx.HTTPStatusError):
                await client.validate_target(TARGET, "example/orders-api")
    asyncio.run(scenario())
    assert len(seen) == 1 and seen[0].url.host == "dojo.test"
    assert seen[0].headers["Authorization"] == "Token test-token"


def test_automatic_target_is_the_exact_product_main_and_dedicated_test():
    async def scenario():
        app = create_mock_app()
        app.state.products[300] = {"id": 300, "name": "example/orders-api-old"}
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.ASGITransport(app=app),
                                     headers={"Authorization": "Token dojo-test-token"}) as http:
            client = DefectDojoClient(http)
            target = await client.resolve_target("example/orders-api", AsyncMock())
            assert target == TARGET
            assert await client.validate_target(target, "example/orders-api") == 1
        assert app.state.context_writes == [] and app.state.writes == []
    asyncio.run(scenario())


@pytest.mark.parametrize("problem", ["missing_product", "duplicate_product", "missing_main", "duplicate_main", "duplicate_test", "wrong_test_type", "wrong_product_name"])
def test_ambiguous_or_wrong_context_never_receives_findings(problem):
    async def scenario():
        app = create_mock_app()
        if problem == "missing_product":
            app.state.products[100]["name"] = "different/orders-api"
        elif problem == "duplicate_product":
            app.state.products[300] = {"id": 300, "name": "example/orders-api"}
        elif problem == "missing_main":
            app.state.engagements[1000]["name"] = "dev"
        elif problem == "duplicate_main":
            app.state.engagements[3000] = {"id": 3000, "product": 100, "name": "main"}
        elif problem == "duplicate_test":
            app.state.tests[30000] = {**app.state.tests[10000], "id": 30000}
        elif problem == "wrong_test_type":
            app.state.tests[10000].update(test_type=2, test_type_name="SAST")
        async def change_product(response):
            if problem == "wrong_product_name" and response.request.url.path == "/api/v2/tests/":
                app.state.products[100]["name"] = "renamed/orders-api"
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.ASGITransport(app=app),
                                     headers={"Authorization": "Token dojo-test-token"},
                                     event_hooks={"response": [change_product]}) as http:
            client = DefectDojoClient(http)
            with pytest.raises(DefectDojoError):
                target = await client.resolve_target("example/orders-api", AsyncMock())
                await client.validate_target(target, "example/orders-api")
        assert app.state.findings == {} and app.state.context_writes == []
    asyncio.run(scenario())


def test_missing_test_and_test_type_are_created_once_under_main_with_documented_fields():
    async def scenario():
        app = create_mock_app()
        del app.state.tests[10000]
        del app.state.test_types[1]
        ensure_owned = AsyncMock()
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.ASGITransport(app=app),
                                     headers={"Authorization": "Token dojo-test-token"}) as http:
            client = DefectDojoClient(http)
            target = await client.resolve_target("example/orders-api", ensure_owned)
            assert target.product_id == 100 and target.engagement_id == 1000
            assert await client.validate_target(target, "example/orders-api") == 3
            assert await client.resolve_target("example/orders-api", ensure_owned) == target
        assert ensure_owned.await_count == 2
        assert [path for path, _ in app.state.context_writes] == ["/api/v2/test_types/", "/api/v2/tests/"]
        created = app.state.tests[target.test_id]
        assert created["engagement"] == 1000 and created["test_type_name"] == "cves"
        assert created["target_start"] == created["target_end"]
        assert app.state.engagements[1001]["name"] == "dev"
    asyncio.run(scenario())


def test_lost_ownership_prevents_automatic_context_creation():
    async def scenario():
        app = create_mock_app()
        del app.state.tests[10000]
        del app.state.test_types[1]
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.ASGITransport(app=app),
                                     headers={"Authorization": "Token dojo-test-token"}) as http:
            with pytest.raises(RuntimeError, match="lease lost"):
                await DefectDojoClient(http).resolve_target("example/orders-api", AsyncMock(side_effect=RuntimeError("lease lost")))
        assert app.state.context_writes == []
    asyncio.run(scenario())


def test_exact_product_match_works_across_pages_even_when_server_ignores_filters():
    seen = []
    def respond(request):
        seen.append(request)
        assert request.url.params["name_exact"] == "example/orders-api" and request.url.host == "dojo.test"
        if request.url.params["offset"] == "0":
            return httpx.Response(200, json={"count": 2, "results": [{"id": 200, "name": "example/orders-api-old"}],
                                            "next": "https://different.test/api/v2/products/?offset=1"})
        return httpx.Response(200, json={"count": 2, "results": [{"id": 100, "name": "example/orders-api"}], "next": None})
    async def scenario():
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.MockTransport(respond)) as http:
            row = await DefectDojoClient(http).find_one("/api/v2/products/", {"name_exact": "example/orders-api"}, {"name": "example/orders-api"})
            assert row["id"] == 100
    asyncio.run(scenario())
    assert len(seen) == 2


@pytest.mark.parametrize("problem", ["missing", "duplicate"])
def test_only_completed_missing_or_duplicate_product_lookup_is_non_retryable(problem):
    async def scenario():
        app = create_mock_app()
        if problem == "missing":
            del app.state.products[100]
        else:
            app.state.products[300] = {**app.state.products[100], "id": 300}
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.ASGITransport(app=app),
                                     headers={"Authorization": "Token dojo-test-token"}) as http:
            with pytest.raises(DefectDojoProductError) as error:
                await DefectDojoClient(http).resolve_target("example/orders-api", AsyncMock())
            assert "example/orders-api" in str(error.value)
        assert app.state.context_writes == [] and app.state.writes == []
    asyncio.run(scenario())


@pytest.mark.parametrize("response", [httpx.Response(503),
    httpx.Response(200, json={"count": 1, "results": [], "next": None}),
    httpx.Response(200, text="<html>login</html>"),
    httpx.Response(200, json={"count": 1, "results": [{"id": True, "name": "example/orders-api"}], "next": None}),
])
def test_product_http_and_payload_errors_are_not_permanent_project_exclusions(response):
    async def scenario():
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.MockTransport(lambda request: response)) as http:
            with pytest.raises((httpx.HTTPError, DefectDojoError)) as error:
                await DefectDojoClient(http).resolve_target("example/orders-api", AsyncMock())
            assert not isinstance(error.value, DefectDojoProductError)
    asyncio.run(scenario())
