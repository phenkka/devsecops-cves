import asyncio
from contextlib import asynccontextmanager
import json
from pathlib import Path
import httpx
import pytest
from main import app
from dev.mock_codescoring import create_mock_app
from service.codescoring import CodeScoringClient, CodeScoringError
from service.funcs.collect_inventory import collect_inventory, get_inventory_timeout
from service.funcs.inventory_worker import create_inventory_app
from service.routes.inventory import get_inventory_http


AUTH = {"Authorization": "Token test-token"}
FIXTURE = Path(__file__).parents[1] / "dev/discovery.json"


def run_collection(discovery=None):
    async def scenario():
        mock = create_mock_app(discovery=discovery)
        async with httpx.AsyncClient(
            base_url="http://codescoring.test", headers=AUTH,
            transport=httpx.ASGITransport(app=mock),
        ) as http:
            return await collect_inventory(CodeScoringClient(http))
    return asyncio.run(scenario())


def test_union_of_projects_and_containers_excludes_unused_and_osa_only():
    components = run_collection().model_dump()["components"]
    assert {row["name"] for row in components} == {
        "opentelemetry.api", "requests", "python3", "alpine-release",
    }
    assert len(components) == 4  # requests occurs both in SCA and a container.
    python = next(row for row in components if row["name"] == "python3")
    assert python == {
        "name": "python3", "version": "3.12.4-r0",
        "purl": "pkg:apk/alpine/python3@3.12.4-r0", "technology": "Apk",
    }
    assert all(set(row) == {"name", "version", "purl", "technology"} for row in components)


def test_reads_all_pages_of_both_sources_and_preserves_filters_and_origin():
    seen = []
    def handler(request):
        assert request.url.host == "codescoring.test"
        assert request.url.path == "/api/dependencies/"
        assert request.headers["Authorization"] == "Token test-token"
        assert "has_vulnerabilities" not in request.url.params
        scope = next(key for key in request.url.params if key.startswith("has_"))
        assert request.url.params[scope] == "true"
        n = int(request.url.params["page"])
        seen.append((scope, n))
        return httpx.Response(200, json={
            "count": 2, "previous": None,
            "next": "https://unrelated.test/other/?page=2" if n == 1 else None,
            "results": [{"name": scope, "version": str(n), "purl": None,
                         "language": {"pk": "Other"}}],
        })
    async def scenario():
        async with httpx.AsyncClient(
            base_url="http://codescoring.test", headers=AUTH, transport=httpx.MockTransport(handler),
        ) as http:
            return await collect_inventory(CodeScoringClient(http))
    result = asyncio.run(scenario())
    assert len(result.components) == 4
    assert seen == [("has_sca_occurrences", 1), ("has_sca_occurrences", 2),
                    ("has_container_image_occurrences", 1), ("has_container_image_occurrences", 2)]


def test_missing_version_and_purl_are_null_and_not_inferred_from_technology():
    fixture = json.loads(FIXTURE.read_text())
    fixture["packages"] = [{
        "name": "some-library", "version": "", "purl": "", "language": {"pk": "Python"},
        "sca_occurrences_count": 1, "container_image_occurrences_count": 0,
    }]
    assert run_collection(fixture).model_dump() == {"components": [{
        "name": "some-library", "version": None, "purl": None, "technology": "Python",
    }]}


def test_does_not_merge_other_ecosystems_versions_or_purl_qualifiers():
    fixture = {"packages": []}
    for language, version, purl in [
        ("Python", "1.0", "pkg:pypi/example@1.0"),
        ("JavaScript", "1.0", "pkg:npm/example@1.0"),
        ("Python", "2.0", "pkg:pypi/example@2.0"),
        ("Apk", "1.0", "pkg:apk/alpine/example@1.0?arch=x86_64"),
        ("Apk", "1.0", "pkg:apk/alpine/example@1.0?arch=aarch64"),
    ]:
        fixture["packages"].append({
            "name": "example", "version": version, "purl": purl, "language": {"pk": language},
            "sca_occurrences_count": 1, "container_image_occurrences_count": 0,
        })
    assert len(run_collection(fixture).components) == 5


def test_failure_of_container_scope_discards_already_collected_project_rows():
    def handler(request):
        if "has_container_image_occurrences" in request.url.params:
            return httpx.Response(403)
        return httpx.Response(200, json={
            "count": 1, "next": None, "results": [
                {"name": "example", "version": "1", "language": {"pk": "Other"}}],
        })
    async def scenario():
        async with httpx.AsyncClient(
            base_url="http://codescoring.test", transport=httpx.MockTransport(handler),
        ) as http:
            with pytest.raises(httpx.HTTPStatusError):
                await collect_inventory(CodeScoringClient(http))
    asyncio.run(scenario())


@pytest.mark.parametrize("field,value", [
    ("name", ""), ("version", 12), ("purl", "not-a-purl"), ("language", {"pk": None}),
])
def test_rejects_malformed_components_instead_of_silently_skipping(field, value):
    row = {"name": "example", "version": "1", "purl": None, "language": {"pk": "Other"},
           "sca_occurrences_count": 1, "container_image_occurrences_count": 0}
    row[field] = value
    with pytest.raises(CodeScoringError):
        run_collection({"packages": [row]})


def test_empty_inventory_is_a_success():
    assert run_collection({"packages": []}).model_dump() == {"components": []}


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf", "3601", "oops"])
def test_invalid_timeout_is_rejected(monkeypatch, value):
    monkeypatch.setenv("INVENTORY_TIMEOUT", value)
    with pytest.raises(ValueError):
        get_inventory_timeout()


@asynccontextmanager
async def worker_http(monkeypatch, handler):
    @asynccontextmanager
    async def create_client(url, token):
        assert url == "http://codescoring.test"
        assert token == "test-token"
        async with httpx.AsyncClient(
            base_url=url, headers=AUTH, transport=httpx.MockTransport(handler),
        ) as http:
            yield CodeScoringClient(http)
    monkeypatch.setenv("CODESCORING_URL", "http://codescoring.test")
    monkeypatch.setenv("CODESCORING_TOKEN", "test-token")
    monkeypatch.delenv("CODESCORING_POLICY_ID", raising=False)
    monkeypatch.setattr("service.funcs.inventory_worker.create_codescoring_client", create_client)
    worker = create_inventory_app()
    async with worker.router.lifespan_context(worker):
        async with httpx.AsyncClient(
            base_url="http://inventory-worker.test", transport=httpx.ASGITransport(app=worker),
        ) as http:
            yield http


def test_busy_worker_rejects_concurrent_collection_and_collects_afresh_later(monkeypatch):
    async def scenario():
        entered, release = asyncio.Event(), asyncio.Event()
        calls = []
        async def handler(request):
            calls.append(request)
            if len(calls) == 1:
                entered.set()
                await release.wait()
            return httpx.Response(200, json={"count": 0, "next": None, "results": []})
        async with worker_http(monkeypatch, handler) as http:
            first = asyncio.create_task(http.get("/inventory"))
            await entered.wait()
            busy = await http.get("/inventory")
            assert busy.status_code == 429
            assert busy.headers["Retry-After"] == "5"
            assert len(calls) == 1
            release.set()
            assert (await first).status_code == 200
            second = await http.get("/inventory")
            assert second.status_code == 200
            assert second.json() == {"components": []}
            assert second.headers["Cache-Control"] == "no-store"
            assert len(calls) == 4
    asyncio.run(scenario())


def test_worker_deadline_releases_busy_state_and_returns_no_partial_inventory(monkeypatch):
    monkeypatch.setenv("INVENTORY_TIMEOUT", "0.01")
    async def scenario():
        blocked = True
        async def handler(request):
            if blocked:
                await asyncio.sleep(10)
            return httpx.Response(200, json={"count": 0, "next": None, "results": []})
        async with worker_http(monkeypatch, handler) as http:
            result = await http.get("/inventory")
            assert result.status_code == 504
            assert "components" not in result.json()
            blocked = False
            assert (await http.get("/inventory")).status_code == 200
    asyncio.run(scenario())


def test_cancelled_collection_releases_worker_for_next_request(monkeypatch):
    async def scenario():
        entered = asyncio.Event()
        blocked = True
        async def handler(request):
            if blocked:
                entered.set()
                await asyncio.sleep(10)
            return httpx.Response(200, json={"count": 0, "next": None, "results": []})
        async with worker_http(monkeypatch, handler) as http:
            task = asyncio.create_task(http.get("/inventory"))
            await entered.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            blocked = False
            assert (await http.get("/inventory")).status_code == 200
    asyncio.run(scenario())


def test_worker_hides_upstream_error_body_and_recovers_on_next_request(monkeypatch):
    async def scenario():
        broken = True
        def handler(request):
            if broken:
                return httpx.Response(401, text="secret-token and internal project details")
            return httpx.Response(200, json={"count": 0, "next": None, "results": []})
        async with worker_http(monkeypatch, handler) as http:
            response = await http.get("/inventory")
            assert response.status_code == 502
            assert "secret-token" not in response.text
            broken = False
            assert (await http.get("/inventory")).status_code == 200
    asyncio.run(scenario())


@pytest.fixture
def inventory_upstream():
    def install(handler):
        async def override():
            async with httpx.AsyncClient(
                base_url="http://inventory-worker.test", transport=httpx.MockTransport(handler),
            ) as http:
                yield http
        app.dependency_overrides[get_inventory_http] = override
    yield install
    app.dependency_overrides.pop(get_inventory_http, None)


def test_public_api_returns_only_components_without_redis_writes_or_saving(client, redis_client, inventory_upstream):
    seen = []
    def handler(request):
        seen.append(request)
        assert "Authorization" not in request.headers
        assert request.url.path == "/inventory"
        return httpx.Response(200, json={"components": [{
            "name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0",
            "technology": "Python",
        }]})
    inventory_upstream(handler)
    for _ in range(2):
        response = client.get("/inventory")
        assert response.status_code == 200
        assert response.json()["components"][0]["version"] == "2.31.0"
        assert response.headers["Cache-Control"] == "no-store"
    assert len(seen) == 2
    redis_client.pipeline.assert_not_called()
    redis_client.hset.assert_not_called()
    redis_client.sadd.assert_not_called()


@pytest.mark.parametrize("upstream_status,body,expected", [
    (429, {"detail": "private"}, 429), (504, {}, 504), (503, {}, 502),
    (302, {}, 502), (200, {"components": "broken"}, 502),
    (200, {"components": [], "projects": ["private"]}, 502),
])
def test_public_api_handles_busy_failed_and_invalid_worker_without_partial_success(
    client, inventory_upstream, upstream_status, body, expected,
):
    inventory_upstream(lambda request: httpx.Response(upstream_status, json=body))
    response = client.get("/inventory")
    assert response.status_code == expected
    assert "private" not in response.text
    assert "components" not in response.json()
    if expected == 429:
        assert response.headers["Retry-After"] == "5"


@pytest.mark.parametrize("error_type,expected", [(httpx.ConnectError, 503), (httpx.ReadTimeout, 504)])
def test_public_api_handles_unavailable_or_timed_out_worker(client, inventory_upstream, error_type, expected):
    def handler(request):
        raise error_type("test upstream failure", request=request)
    inventory_upstream(handler)
    assert client.get("/inventory").status_code == expected


def test_inventory_does_not_require_a_policy_and_policy_operations_fail_without_id():
    async def scenario():
        def handler(request):
            raise AssertionError("Policy operations must not make any HTTP calls without policy ID")
        async with httpx.AsyncClient(base_url="http://codescoring.test", transport=httpx.MockTransport(handler)) as http:
            client = CodeScoringClient(http)
            with pytest.raises(CodeScoringError, match="Policy ID"):
                await client.get_policy()
            with pytest.raises(CodeScoringError, match="Policy ID"):
                await client.update_conditions({})
    asyncio.run(scenario())


def test_http_failure_logs_status_scope_and_page_without_secrets(monkeypatch, caplog):
    async def scenario():
        def handler(request):
            return httpx.Response(403, text="secret-token and private project names")
        async with worker_http(monkeypatch, handler) as http:
            assert (await http.get("/inventory")).status_code == 502
    asyncio.run(scenario())
    assert "HTTP 403, scope=projects, page=1" in caplog.text
    assert "secret-token" not in caplog.text
    assert "private project names" not in caplog.text


def test_api_relays_valid_inventory_json_without_repacking_it(client, inventory_upstream):
    body = b'{ "components": [ { "name": "example", "version": null, "purl": null, "technology": "Other" } ] }\n'
    inventory_upstream(lambda request: httpx.Response(200, content=body, headers={"Content-Type": "application/json"}))
    response = client.get("/inventory")
    assert response.status_code == 200
    assert response.content == body
    assert response.headers["Content-Type"] == "application/json"
    assert response.headers["Cache-Control"] == "no-store"
