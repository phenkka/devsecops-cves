import asyncio
import json
from pathlib import Path
import httpx
import pytest
from service.funcs.find_components import normalize_finding
from service.funcs.prepare_alert import format_request_result, prepare_alert
from service.funcs.prepare_mattermost import inline_code, prepare_mattermost
from service.funcs.send_mattermost import ready_for_mattermost
from service.mattermost import MattermostClient, MattermostError, create_mattermost_client, mattermost_enabled, validate_webhook_url
from service.schemas import RequestResult


REQUEST_ID = "550e8400-e29b-41d4-a716-446655440000"
WEBHOOK_URL = "http://mattermost.test/hooks/test-secret"


def example_result():
    fixture = json.loads((Path(__file__).parents[1] / "dev/discovery.json").read_text())
    finding = normalize_finding(fixture["findings"][0])
    finding["purl"] = fixture["packages"][0]["purl"]
    discovery = {
        "CVE-2026-40894": {
            "codescoring": {"status": "found", "severity": "medium"}, "cve_cna": {"status": "not_found"},
            "matches": [finding],
        },
        "CVE-2099-9999999": {
            "codescoring": {"status": "not_found"}, "cve_cna": {"status": "not_found"}, "matches": [],
        },
    }
    return format_request_result(RequestResult(
        request_id=REQUEST_ID, cves=list(discovery), status="ready", policy_status="updated",
        lookup_status="partial", revision=1, created_at="2026-12-17T10:00:00Z",
        alert=prepare_alert(REQUEST_ID, list(discovery), discovery, 1),
        defectdojo={
            "status": "checked", "revision": 1, "base_url": "https://dojo.example.org",
            "projects": [{
                "project_id": 1, "project_name": "example/orders-api", "product_id": 100,
                "status": "checked", "priority": "high", "priority_reasons": ["endpoint_domain"],
                "external": False, "deployed_regions": ["RU", "KZ"],
                "metadata_status": "checked", "endpoints_status": "checked", "endpoint_count": 1,
                "priority_endpoints": [{"id": 1, "host": "api.goldapple.ru", "matched_domain": "goldapple.ru"}],
            }],
        },
    ))


def test_message_contains_cve_severity_priority_component_projects_and_locations():
    text = prepare_mattermost(example_result())
    for value in [
        REQUEST_ID, "CVE-2026-40894", "CVE-2099-9999999", "medium", "high",
        "opentelemetry.api", "1.9.0", "pkg:nuget/opentelemetry.api@1.9.0",
        "example/orders-api", "main", "/app/bom.json", "1.15.3", "api.goldapple.ru",
        "https://dojo.example.org/product/100", "unconfirmed",
    ]:
        assert value in text
    assert "Совпадения с компонентами и проектами пока не найдены" in text
    assert "**Серьезность**" in text and "**Приоритет алерта**" in text


def test_formatter_preserves_all_projects_in_large_alert():
    result = example_result()
    original = result.alert.cves[0].matches[0]
    matches = []
    for index in range(100):
        match = original.model_copy(deep=True)
        match.project.name = f"example/project-{index}"
        matches.append(match)
    result.alert.cves[0].matches = matches
    text = prepare_mattermost(result)
    assert len(text) > 16383
    assert all(f"example/project-{index} " in text for index in range(100))
    assert text.count("**Проект**") == 100


def test_inline_code_handles_backticks_and_line_breaks():
    assert inline_code("a`b\nc") == "`` a`b c ``"
    assert inline_code("plain") == "` plain `"


def test_delivery_can_complete_with_unconfirmed_cve_after_all_dd_checks():
    assert ready_for_mattermost(example_result(), True)


@pytest.mark.parametrize("field,value", [
    ("status", "processing"), ("policy_status", "pending"), ("alert", None), ("defectdojo", None),
])
def test_delivery_waits_for_required_base_data(field, value):
    result = example_result()
    setattr(result, field, value)
    assert not ready_for_mattermost(result, True)


@pytest.mark.parametrize("field,value", [
    ("status", "pending"), ("pending_project_count", 1), ("error_project_count", 1),
    ("next_retry_at", "2026-12-17T11:00:00Z"),
])
def test_delivery_waits_for_unfinished_or_failed_dd_check(field, value):
    result = example_result()
    setattr(result.defectdojo, field, value)
    assert not ready_for_mattermost(result, True)


def test_terminal_dd_skip_allows_delivery_with_partial_details():
    result = example_result()
    result.defectdojo.status = "partial"
    result.defectdojo.checked_project_count = 0
    result.defectdojo.skipped_project_count = 1
    assert ready_for_mattermost(result, True)


def test_disabled_dd_allows_delivery_of_base_result():
    result = example_result()
    result.defectdojo = None
    assert ready_for_mattermost(result, False)


def test_webhook_uses_json_text_and_redacts_secret_in_http_logs(caplog):
    async def scenario():
        requests = []
        def respond(request):
            requests.append(request)
            return httpx.Response(200, text="ok")
        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as http:
            await MattermostClient(http, WEBHOOK_URL).post_message('CVE "пример"\nСтрока 2')
        assert len(requests) == 1
        assert json.loads(requests[0].content) == {"text": 'CVE "пример"\nСтрока 2'}
        assert requests[0].headers["Content-Type"].startswith("application/json")
    caplog.set_level("INFO", logger="httpx")
    asyncio.run(scenario())
    assert "test-secret" not in caplog.text and "<mattermost-webhook>" in caplog.text


@pytest.mark.parametrize("status,body", [(200, "unexpected"), (301, ""), (401, "bad token"), (429, ""), (503, "")])
def test_failed_webhook_response_is_not_acknowledged_and_secret_is_not_logged(status, body, caplog):
    async def scenario():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(status, text=body))) as http:
            with pytest.raises(MattermostError) as caught:
                await MattermostClient(http, WEBHOOK_URL).post_message("test")
            assert "test-secret" not in str(caught.value)
    caplog.set_level("INFO", logger="httpx")
    asyncio.run(scenario())
    assert "test-secret" not in caplog.text


@pytest.mark.parametrize("url", [
    "https://mattermost.example.org", "ftp://mattermost.example.org/hooks/token",
    "http://user:password@mattermost.example.org/hooks/token", "http://mattermost.example.org/hooks/token#fragment",
])
def test_webhook_configuration_requires_full_http_url_without_embedded_credentials(url):
    with pytest.raises(MattermostError):
        validate_webhook_url(url)


def test_empty_webhook_setting_disables_optional_integration(monkeypatch):
    monkeypatch.delenv("MATTERMOST_WEBHOOK_URL", raising=False)
    assert not mattermost_enabled()
    async def scenario():
        async with create_mattermost_client() as client:
            assert client is None
    asyncio.run(scenario())


@pytest.mark.parametrize("channel,expected", [
    ("cve-alerts", {"text": "test", "channel": "cve-alerts"}),
    ("  cve-alerts  ", {"text": "test", "channel": "cve-alerts"}),
    ("", {"text": "test"}),
    ("   ", {"text": "test"}),
])
def test_webhook_payload_uses_optional_channel(channel, expected):
    async def scenario():
        payloads = []
        def respond(request):
            payloads.append(json.loads(request.content))
            return httpx.Response(200, text="ok")
        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as http:
            await MattermostClient(http, WEBHOOK_URL, channel).post_message("test")
        assert payloads == [expected]
    asyncio.run(scenario())


def test_client_factory_reads_channel_from_environment(monkeypatch):
    monkeypatch.setenv("MATTERMOST_WEBHOOK_URL", WEBHOOK_URL)
    monkeypatch.setenv("MATTERMOST_CHANNEL", "  cve-alerts  ")
    async def scenario():
        async with create_mattermost_client() as client:
            assert client.channel == "cve-alerts"
            assert client.webhook_url == WEBHOOK_URL
    asyncio.run(scenario())
