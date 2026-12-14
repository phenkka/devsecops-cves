import asyncio
import json

import httpx
import pytest

from service import check_codescoring
from service.codescoring import CodeScoringClient, CodeScoringError, validate_api_url


def test_real_client_reads_policy_without_mock_fields():
    async def scenario():
        requests = []
        policy = {"pk": 7, "conditions": {"opaque": {"keep": [1, 2]}}}
        def handler(request):
            requests.append(request)
            return httpx.Response(200, json=policy)
        async with httpx.AsyncClient(
            base_url="https://codescoring.example.org",
            headers={"Authorization": "Token example-token"},
            transport=httpx.MockTransport(handler),
        ) as http:
            assert await CodeScoringClient(http, 7).get_policy() == policy
        assert len(requests) == 1
        assert requests[0].method == "GET"
        assert requests[0].url.path == "/api/policies/7/"
        assert requests[0].headers["Authorization"] == "Token example-token"
    asyncio.run(scenario())


def test_transport_sends_exact_conditions_and_confirms_with_get():
    async def scenario():
        conditions = {"opaque": {"nested": ["value"]}}
        methods = []
        def handler(request):
            methods.append(request.method)
            if request.method == "PATCH":
                assert json.loads(request.content) == {"conditions": conditions}
                return httpx.Response(200, json={})
            return httpx.Response(200, json={"pk": 7, "conditions": conditions})
        async with httpx.AsyncClient(
            base_url="https://codescoring.example.org", transport=httpx.MockTransport(handler)
        ) as http:
            await CodeScoringClient(http, 7).update_conditions(conditions)
        assert methods == ["PATCH", "GET"]
    asyncio.run(scenario())


def test_transport_does_not_confirm_unsaved_conditions():
    async def scenario():
        def handler(request):
            return httpx.Response(200, json={"pk": 7, "conditions": {"unchanged": True}})
        async with httpx.AsyncClient(
            base_url="https://codescoring.example.org", transport=httpx.MockTransport(handler)
        ) as http:
            with pytest.raises(CodeScoringError, match="not confirmed"):
                await CodeScoringClient(http, 7).update_conditions({"changed": True})
    asyncio.run(scenario())


@pytest.mark.parametrize("policy", [[], {"pk": 8, "conditions": {}}, {"pk": 7, "conditions": []}])
def test_transport_rejects_wrong_policy_response(policy):
    async def scenario():
        async with httpx.AsyncClient(
            base_url="https://codescoring.example.org",
            transport=httpx.MockTransport(lambda request: httpx.Response(200, json=policy)),
        ) as http:
            with pytest.raises(CodeScoringError):
                await CodeScoringClient(http, 7).get_policy()
    asyncio.run(scenario())


@pytest.mark.parametrize("url", [
    "ftp://codescoring.example.org", "https://codescoring.example.org/api/",
    "https://user:password@codescoring.example.org", "https://codescoring.example.org/?x=1",
    "https://codescoring.example.org/#fragment", "/relative",
])
def test_rejects_invalid_api_origins(url):
    with pytest.raises(ValueError):
        validate_api_url(url)


def test_check_command_only_reads_policy_and_does_not_print_token(monkeypatch, capsys):
    requests = []
    original_client = httpx.AsyncClient
    def handler(request):
        requests.append(request)
        assert request.headers["Authorization"] == "Token private-example-token"
        return httpx.Response(200, json={
            "pk": 7, "is_active": True, "is_blocks_build": True,
            "conditions": {"unknown": {"leave_unchanged": True}},
        })
    def factory(**kwargs):
        assert kwargs["follow_redirects"] is False
        assert kwargs["trust_env"] is False
        return original_client(**kwargs, transport=httpx.MockTransport(handler))
    monkeypatch.setattr(check_codescoring.httpx, "AsyncClient", factory)
    monkeypatch.setenv("CODESCORING_URL", "https://codescoring.example.org")
    monkeypatch.setenv("CODESCORING_TOKEN", "private-example-token")
    monkeypatch.setenv("CODESCORING_POLICY_ID", "7")
    assert check_codescoring.main() == 0
    output = capsys.readouterr()
    assert json.loads(output.out)["policy_id"] == 7
    assert "private-example-token" not in output.out + output.err
    assert [request.method for request in requests] == ["GET"]


def test_check_command_fails_without_configuration(monkeypatch, capsys):
    monkeypatch.delenv("CODESCORING_URL", raising=False)
    assert check_codescoring.main() == 1
    assert "CODESCORING_URL" in capsys.readouterr().err


@pytest.mark.parametrize("status", [301, 401, 403, 404, 500])
def test_check_command_reports_http_failure_without_following_redirect(monkeypatch, capsys, status):
    requests = []
    original_client = httpx.AsyncClient
    def handler(request):
        requests.append(request)
        return httpx.Response(status, headers={"Location": "https://elsewhere.example.org"})
    def factory(**kwargs):
        return original_client(**kwargs, transport=httpx.MockTransport(handler))
    monkeypatch.setattr(check_codescoring.httpx, "AsyncClient", factory)
    monkeypatch.setenv("CODESCORING_URL", "https://codescoring.example.org")
    monkeypatch.setenv("CODESCORING_TOKEN", "private-example-token")
    monkeypatch.setenv("CODESCORING_POLICY_ID", "7")
    assert check_codescoring.main() == 1
    output = capsys.readouterr()
    assert f"HTTP {status}" in output.err
    assert "private-example-token" not in output.out + output.err
    assert len(requests) == 1
