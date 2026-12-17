import asyncio
from copy import deepcopy
import httpx
import pytest
from dev.mock_defectdojo import create_mock_app
from service.defectdojo import DefectDojoClient, DefectDojoError, DefectDojoProductError, create_defectdojo_client
from service.funcs.utils.domains import DEFAULT_PRIORITY_DOMAINS, domains_for_regions, matched_domain, priority_domains


@pytest.mark.parametrize("host,expected", [
    ("goldapple.ru", "goldapple.ru"), ("api.goldapple.ru", "goldapple.ru"),
    ("a.b.goldapple.by", "goldapple.by"), ("API.GOLDAPPLE.KZ.", "goldapple.kz"),
    ("api.goldapple.ae", "goldapple.ae"), ("api.goldapple.sa", "goldapple.sa"),
    ("api.goldapple.qa", "goldapple.qa"), ("plaid-orders.goldapple.ru", "goldapple.ru"),
    ("goldapple.ru.example.com", None), ("evilgoldapple.ru", None),
    ("api.goldapple.cn", None), ("plaid-example.test", None), ("api.goldapple", None),
    ("https://goldapple.ru", None), ("goldapple.ru:443", None), ("example.com/goldapple.ru", None),
    ("goldapple.ru@example.com", None), ("127.0.0.1", None), ("", None),
    ("goldapple.ru..", None), ("*.goldapple.ru", None), ("goldapple.ru%00", None),
    ("goldаpple.ru", None),  # Cyrillic letter is not the configured Latin domain.
])
def test_domain_matching_is_exact_or_a_real_subdomain(host, expected):
    assert matched_domain(host, priority_domains(DEFAULT_PRIORITY_DOMAINS)) == expected


@pytest.mark.parametrize("regions,expected", [
    (["RU"], ("goldapple.ru",)),
    (["ru", "KZ"], ("goldapple.ru", "goldapple.kz")),
    (["AE", "SA"], ("goldapple.ae", "goldapple.sa")),
    (["RU", "CN"], ("goldapple.ru",)),
    ([], priority_domains(DEFAULT_PRIORITY_DOMAINS)),
    (["CN"], priority_domains(DEFAULT_PRIORITY_DOMAINS)),
])
def test_project_regions_select_configured_domains_or_use_defaults(regions, expected):
    assert domains_for_regions(priority_domains(DEFAULT_PRIORITY_DOMAINS), regions) == expected


def test_project_regions_respect_custom_domain_configuration():
    assert domains_for_regions(("goldapple.ru", "goldapple.cn"), ["CN"]) == ("goldapple.cn",)
    assert domains_for_regions((), ["RU"]) == ()


def test_configurable_domains_can_add_an_exact_plaid_root_without_guessing():
    domains = priority_domains(" GoldApple.ru,plaid.example.test,goldapple.ru ")
    assert domains == ("goldapple.ru", "plaid.example.test")
    assert matched_domain("api.plaid.example.test", domains) == "plaid.example.test"
    assert matched_domain("plaid-other.example.test", domains) is None
    assert priority_domains("") == ()
    assert matched_domain("goldapple.ru", ()) is None


@pytest.mark.parametrize("value", ["https://goldapple.ru", "goldapple.ru/path", "goldapple.ru:443",
                                  "*.goldapple.ru", ".goldapple.ru", "ru", "127.0.0.1", "goldapple.ru,,goldapple.kz"])
def test_invalid_domain_configuration_is_rejected(value):
    with pytest.raises(ValueError):
        priority_domains(value)


def test_client_reads_exact_product_and_all_its_endpoints_without_mutations():
    async def scenario():
        app = create_mock_app()
        before = deepcopy((app.state.products, app.state.endpoints))
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.ASGITransport(app=app),
                                     headers={"Authorization": "Token dojo-test-token"}) as http:
            client = DefectDojoClient(http)
            product = await client.find_product("example/orders-api")
            product_id = product["id"]
            endpoints = await client.get_endpoints(product_id)
        assert product_id == 100 and {row["id"] for row in endpoints} == {1, 2}
        assert before == (app.state.products, app.state.endpoints)
        assert all(method == "GET" for method, _, _ in app.state.requests)
        assert all("userinfo" not in row and "query" not in row for row in endpoints)
    asyncio.run(scenario())


@pytest.mark.parametrize("problem", ["missing", "duplicate"])
def test_missing_or_duplicate_product_is_a_terminal_lookup_error(problem):
    async def scenario():
        app = create_mock_app()
        if problem == "missing":
            del app.state.products[100]
        else:
            app.state.products[300] = {**app.state.products[100], "id": 300}
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.ASGITransport(app=app),
                                     headers={"Authorization": "Token dojo-test-token"}) as http:
            with pytest.raises(DefectDojoProductError, match="example/orders-api"):
                await DefectDojoClient(http).find_product("example/orders-api")
    asyncio.run(scenario())


def test_pagination_keeps_original_host_and_filters_even_if_next_url_has_another_host():
    seen = []
    def respond(request):
        seen.append(request)
        assert request.url.host == "dojo.test" and request.url.params["product"] == "100"
        offset = int(request.url.params["offset"])
        row = {"id": offset + 1, "product": 100, "host": "api.goldapple.ru"}
        return httpx.Response(200, json={"count": 2, "results": [row],
                                        "next": "https://different.test/other?offset=1" if offset == 0 else None})
    async def scenario():
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.MockTransport(respond)) as http:
            assert len(await DefectDojoClient(http).get_endpoints(100)) == 2
    asyncio.run(scenario())
    assert len(seen) == 2


@pytest.mark.parametrize("reply", [[], {"count": 1, "results": [], "next": None},
    {"count": 1, "results": []}, {"count": 1, "results": [{}], "next": "?offset=0"},
    {"count": True, "results": [], "next": None},
    {"count": 1, "results": [{"id": True, "name": "example/orders-api"}], "next": None},
])
def test_invalid_product_response_does_not_permanently_skip_a_project(reply):
    async def scenario():
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.MockTransport(lambda request: httpx.Response(200, json=reply))) as http:
            with pytest.raises(DefectDojoError) as error:
                await DefectDojoClient(http).find_product("example/orders-api")
            assert not isinstance(error.value, DefectDojoProductError)
    asyncio.run(scenario())


@pytest.mark.parametrize("row", [{"id": 1, "host": "goldapple.ru"},
    {"id": True, "host": "goldapple.ru", "product": 100},
    {"id": 1, "host": None, "product": 100}, {"id": 1, "host": "goldapple.ru", "product": True}])
def test_invalid_endpoint_response_is_not_a_completed_negative_check(row):
    async def scenario():
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.MockTransport(
                lambda request: httpx.Response(200, json={"count": 1, "results": [row], "next": None}))) as http:
            with pytest.raises(DefectDojoError):
                await DefectDojoClient(http).get_endpoints(100)
    asyncio.run(scenario())


def test_endpoints_of_a_different_product_do_not_raise_priority():
    async def scenario():
        row = {"id": 1, "host": "goldapple.ru", "product": 200}
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.MockTransport(
                lambda request: httpx.Response(200, json={"count": 1, "results": [row], "next": None}))) as http:
            assert await DefectDojoClient(http).get_endpoints(100) == []
    asyncio.run(scenario())


@pytest.mark.parametrize("status", [400, 401, 403, 404, 429, 500, 503])
def test_http_errors_are_retryable_and_not_product_not_found(status):
    async def scenario():
        async with httpx.AsyncClient(base_url="http://dojo.test", transport=httpx.MockTransport(lambda request: httpx.Response(status))) as http:
            with pytest.raises(httpx.HTTPStatusError):
                await DefectDojoClient(http).find_product("example/orders-api")
    asyncio.run(scenario())


def test_disabled_integration_needs_no_dd_credentials(monkeypatch):
    monkeypatch.setenv("DEFECTDOJO_ENABLED", "false")
    monkeypatch.delenv("DEFECTDOJO_URL", raising=False)
    monkeypatch.delenv("DEFECTDOJO_TOKEN", raising=False)
    async def scenario():
        async with create_defectdojo_client() as client:
            assert client is None
    asyncio.run(scenario())


def test_factory_uses_read_only_client_token_and_no_redirects(monkeypatch):
    monkeypatch.setenv("DEFECTDOJO_ENABLED", "true")
    monkeypatch.setenv("DEFECTDOJO_URL", "http://dojo.test")
    monkeypatch.setenv("DEFECTDOJO_TOKEN", "test-token")
    monkeypatch.setenv("DEFECTDOJO_PRIORITY_DOMAINS", "goldapple.ru,plaid.example.test")
    seen, original = [], httpx.AsyncClient
    def respond(request):
        seen.append(request)
        return httpx.Response(302, headers={"Location": "https://different.test/login"})
    def factory(**kwargs):
        assert kwargs["follow_redirects"] is False and kwargs["trust_env"] is False
        assert kwargs.get("verify", True) is True
        return original(**kwargs, transport=httpx.MockTransport(respond))
    monkeypatch.setattr("service.defectdojo.httpx.AsyncClient", factory)
    async def scenario():
        async with create_defectdojo_client() as client:
            assert client.domains == ("goldapple.ru", "plaid.example.test")
            with pytest.raises(httpx.HTTPStatusError):
                await client.find_product("example/orders-api")
    asyncio.run(scenario())
    assert len(seen) == 1 and seen[0].method == "GET" and seen[0].headers["Authorization"] == "Token test-token"
