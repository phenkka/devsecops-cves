import asyncio
import json
from pathlib import Path
import httpx
import pytest
from service.funcs.find_components import normalize_finding
from service.funcs.prepare_alert import prepare_alert
from service.funcs.prepare_mattermost import inline_code, prepare_mattermost
from service.mattermost import MattermostClient, MattermostError, create_mattermost_client, mattermost_enabled, validate_webhook_url
from service.schemas import ProjectDefectDojoResult


REQUEST_ID = "550e8400-e29b-41d4-a716-446655440000"
WEBHOOK_URL = "http://mattermost.test/hooks/test-secret"


def example_result():
    fixture = json.loads((Path(__file__).parents[1] / "dev/discovery.json").read_text())
    finding = normalize_finding(fixture["findings"][0])
    finding["purl"] = fixture["packages"][0]["purl"]
    finding["project"]["version_name"] = "60fa5ddd"
    discovery = {
        "CVE-2026-40894": {
            "codescoring": {"status": "found", "severity": "medium", "matches": [finding]},
            "cve_cna": {"status": "not_found"},
            "matches": [finding],
        },
        "CVE-2099-9999999": {
            "codescoring": {"status": "not_found"}, "cve_cna": {"status": "not_found"}, "matches": [],
        },
    }
    alerts = [prepare_alert(cve, row, "https://codescoring.example.org/") for cve, row in discovery.items()]
    match = alerts[0].matches[0]
    match.alert_priority = "high"
    match.defectdojo = ProjectDefectDojoResult(
        check_status="checked", asset_url="https://dojo.example.org/asset/100",
    )
    return alerts


def test_message_contains_cve_summary_and_links_to_the_package_and_asset():
    result = example_result()
    text = prepare_mattermost(result[0])
    for value in [
        "CVE-2026-40894", "medium", "Поиск ` partial `",
        "🔴 Высокий приоритет", "opentelemetry.api 1.9.0", "example/orders-api", "1.15.3",
        "[Тык](https://dojo.example.org/asset/100)",
    ]:
        assert value in text
    assert text.count("[Тык]") == 2
    assert text.endswith(
        "📦 ` opentelemetry.api 1.9.0 ` · [Тык](https://codescoring.example.org/cabinet/catalog/packages/715)"
        " · (испр. в ` 1.15.3 `)  \n"
        "📁 ` example/orders-api ` · [Тык](https://dojo.example.org/asset/100)"
    )
    assert not any(value in text for value in ["api.goldapple.ru", "host=", "/app/bom.json", "pkg:nuget",
                                                "60fa5ddd", "/api/v2/endpoints/"])
    assert text.startswith("**🔎 CVE-2026-40894**") and "CVE-2099-9999999" not in text


def test_message_for_cve_without_matches_has_no_markdown_heading_or_request_id():
    result = example_result()
    text = prepare_mattermost(result[1])
    assert text.startswith("**🔎 CVE-2099-9999999**") and "CVE-2026-40894" not in text
    assert "_В проектах CodeScoring совпадений по этой CVE не найдено_" in text
    assert REQUEST_ID not in text
    assert not any(line.startswith("#") for line in text.splitlines())


def test_formatter_preserves_all_projects_in_large_alert():
    result = example_result()
    original = result[0].matches[0]
    matches = []
    for index in range(100):
        match = original.model_copy(deep=True)
        match.project.name = f"example/project-{index}"
        match.project.pk = index + 1
        matches.append(match)
    matches[-1].alert_priority = "normal"
    matches.append(matches[0])
    result[0].matches = matches
    text = prepare_mattermost(result[0])
    assert len(text) < 16383
    assert "Проекты **100**" in text
    assert all(f"example/project-{index} " in text for index in range(100))
    assert sum(line.startswith("📁 ") for line in text.splitlines()) == 100
    assert text.count("opentelemetry.api 1.9.0") == 2
    assert text.index("🔴 Высокий приоритет") < text.index("⚪ Обычный приоритет")


def test_formatter_groups_projects_by_package_card():
    alert = example_result()[0]
    first = alert.matches[0]
    second = first.model_copy(deep=True)
    second.project.name = "example/other-orders-api"
    third = first.model_copy(deep=True)
    third.project.name = "example/reports-api"
    third.component.package_url = "https://codescoring.example.org/cabinet/catalog/packages/716"
    alert.matches = [first, second, third]

    text = prepare_mattermost(alert)
    assert text.count("📦 ") == 2
    assert "📁 ` example/other-orders-api ` · [Тык](https://dojo.example.org/asset/100)\n\n📦 " in text
    assert "/packages/716) · (испр. в ` 1.15.3 `)  \n📁 ` example/reports-api `" in text


def test_inline_code_handles_backticks_and_line_breaks():
    assert inline_code("a`b\nc") == "`` a`b c ``"
    assert inline_code("plain") == "` plain `"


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
