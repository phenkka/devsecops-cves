import asyncio
from copy import deepcopy

import httpx
import pytest

from dev.mock_codescoring import create_mock_app
from service.funcs.add_cves import add_cves
from service.codescoring import CodeScoringClient, CodeScoringError


@pytest.mark.parametrize("url", ["http://localhost:8081", "https://codescoring.example.org"])
def test_same_client_merges_cves_without_losing_existing_conditions(url):
    async def scenario():
        app = create_mock_app()
        app.state.policy["conditions"]["children"].append({
            "value": "YES", "operator": "exactly_match", "parameter": "dependency_is_dangerous",
        })
        before = deepcopy(app.state.policy)
        patches = []
        async def record_request(request):
            if request.method == "PATCH":
                import json
                patches.append(json.loads(request.content))
        async with httpx.AsyncClient(
            base_url=url,
            headers={"Authorization": "Token test-token"},
            transport=httpx.ASGITransport(app=app),
            event_hooks={"request": [record_request]},
        ) as http:
            client = CodeScoringClient(http, 1, "/children/0/value/items")
            await add_cves(client, ["CVE-2022-22965", "CVE-2021-44228", "CVE-2022-22965"])
            await add_cves(client, ["CVE-2022-22965"])
        expected = deepcopy(before)
        expected["conditions"]["children"][0]["value"]["items"] = [
            "CVE-2021-44228", "CVE-2024-3094", "CVE-2022-22965",
        ]
        assert app.state.policy == expected
        assert patches == [{"conditions": expected["conditions"]}]
        assert app.state.policy["is_active"] is False
        assert app.state.policy["is_blocks_build"] is False
    asyncio.run(scenario())


def test_same_client_updates_nested_list_in_another_fixture():
    async def scenario():
        # Synthetic structure to exercise JSON Pointer, not a claimed vendor schema.
        original = {"pk": 7, "conditions": {"groups": [{
            "values": ["CVE-2021-44228"], "other": {"keep": True},
        }], "unrelated": [1, 2]}}
        app = create_mock_app(original)
        async with httpx.AsyncClient(
            base_url="https://codescoring.example.org",
            headers={"Authorization": "Token test-token"},
            transport=httpx.ASGITransport(app=app),
        ) as http:
            await add_cves(CodeScoringClient(http, 7, "/groups/0/values"), ["CVE-2024-3094"])
        assert app.state.policy == {"pk": 7, "conditions": {"groups": [{
            "values": ["CVE-2021-44228", "CVE-2024-3094"], "other": {"keep": True},
        }], "unrelated": [1, 2]}}
        assert original["conditions"]["groups"][0]["values"] == ["CVE-2021-44228"]
    asyncio.run(scenario())


@pytest.mark.parametrize("failure", ["unauthorized", "patch_failure", "unconfirmed", "wrong_policy", "invalid_conditions", "redirect", "invalid_json"])
def test_does_not_confirm_failed_or_invalid_policy_update(failure):
    async def scenario():
        policy = create_mock_app().state.policy
        methods = []
        def handler(request):
            methods.append(request.method)
            if failure == "unauthorized":
                return httpx.Response(401, json={"detail": "Unauthorized"})
            if failure == "redirect":
                return httpx.Response(302, headers={"Location": "https://example.org"})
            if failure == "invalid_json":
                return httpx.Response(200, text="not json")
            if failure == "wrong_policy":
                return httpx.Response(200, json={**policy, "pk": 99})
            if failure == "invalid_conditions":
                return httpx.Response(200, json={**policy, "conditions": {"unexpected": []}})
            if request.method == "PATCH" and failure == "patch_failure":
                return httpx.Response(503, json={"detail": "Unavailable"})
            return httpx.Response(200, json=policy)
        async with httpx.AsyncClient(
            base_url="http://localhost:8081", transport=httpx.MockTransport(handler),
            follow_redirects=False,
        ) as http:
            with pytest.raises((httpx.HTTPStatusError, CodeScoringError)):
                await add_cves(CodeScoringClient(http, 1, "/children/0/value/items"), ["CVE-2022-22965"])
        if failure == "unconfirmed":
            assert methods == ["GET", "PATCH", "GET"]
        if failure in {"wrong_policy", "invalid_conditions", "redirect", "invalid_json"}:
            assert methods == ["GET"]
    asyncio.run(scenario())


def test_already_present_cves_do_not_trigger_patch():
    async def scenario():
        policy = create_mock_app().state.policy
        methods = []
        def handler(request):
            methods.append(request.method)
            return httpx.Response(200, json=policy)
        async with httpx.AsyncClient(
            base_url="http://localhost:8081", transport=httpx.MockTransport(handler)
        ) as http:
            await add_cves(CodeScoringClient(http, 1, "/children/0/value/items"), ["CVE-2021-44228"])
        assert methods == ["GET"]
    asyncio.run(scenario())


@pytest.mark.parametrize("path,conditions", [
    (None, {"values": []}),
    ("/absent", {"values": []}),
    ("/values", {"values": "CVE-2021-44228"}),
    ("/values", {"values": [123]}),
    ("/values/0", {"values": []}),
    ("/values/-1", {"values": [[]]}),
    ("/values/00", {"values": [[]]}),
    ("/values/-", {"values": [[]]}),
    ("/values/child", {"values": "scalar"}),
])
def test_wrong_path_or_value_does_not_send_patch(path, conditions):
    async def scenario():
        methods = []
        def handler(request):
            methods.append(request.method)
            return httpx.Response(200, json={"pk": 1, "conditions": conditions})
        async with httpx.AsyncClient(
            base_url="https://codescoring.example.org", transport=httpx.MockTransport(handler)
        ) as http:
            with pytest.raises(CodeScoringError):
                await add_cves(CodeScoringClient(http, 1, path), ["CVE-2024-3094"])
        assert methods == ["GET"]
    asyncio.run(scenario())


@pytest.mark.parametrize("path", ["", "values", "#/values", "/bad~2", "/bad~"])
def test_rejects_malformed_pointer_at_initialization(path):
    async def scenario():
        async with httpx.AsyncClient(base_url="https://codescoring.example.org") as http:
            with pytest.raises(ValueError):
                CodeScoringClient(http, 1, path)
    asyncio.run(scenario())


def test_json_pointer_decodes_escaped_keys_in_correct_order():
    async def scenario():
        async with httpx.AsyncClient(base_url="https://codescoring.example.org") as http:
            client = CodeScoringClient(http, 1, "/a~1b/~01")
            values = ["CVE-2024-3094"]
            assert client.get_cve_list({"a/b": {"~1": values}}) is values
    asyncio.run(scenario())
