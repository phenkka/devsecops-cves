import asyncio
from contextlib import asynccontextmanager
import json
import os
from types import SimpleNamespace
from urllib.parse import urlsplit
from uuid import uuid4
import httpx
import pytest
from redis.asyncio import Redis
from dev.mock_codescoring import create_mock_app as create_cs
from dev.mock_defectdojo import create_mock_app as create_dd
from service.codescoring import CodeScoringClient
from service.defectdojo import DefectDojoClient
from service.funcs.utils.advisories import AdvisoryClients
from service.funcs.utils.cve_records import CveRecordClient
from service.funcs.utils.leases import hold_lease
from service.funcs.worker import process_request
from service.funcs.send_defectdojo import deliver_request
from service.schemas import CveList
from service.storage import save_cve_request, get_cve_request
import service.storage as storage


@pytest.fixture
def dojo_case(monkeypatch):
    url = os.getenv("CVE_TEST_REDIS_URL")
    if not url:
        pytest.skip("Set CVE_TEST_REDIS_URL to an isolated local Redis")
    if urlsplit(url).hostname not in {"localhost", "127.0.0.1", "::1"}:
        pytest.fail("DefectDojo delivery tests require localhost Redis")
    prefix = f"test:dojo:{uuid4().hex}"
    pending, recheck, queue = prefix+":pending", prefix+":recheck", prefix+":delivery"
    monkeypatch.setattr(storage, "PENDING_REQUESTS_KEY", pending)
    monkeypatch.setattr(storage, "RECHECK_REQUESTS_KEY", recheck)
    monkeypatch.setattr(storage, "DEFECTDOJO_PENDING_KEY", queue)

    @asynccontextmanager
    async def connect(hooks=None, transport=None):
        redis = Redis.from_url(url, decode_responses=True, socket_timeout=2, socket_connect_timeout=2)
        cs_app, dd_app = create_cs(), create_dd()
        policy_id = uuid4().int
        cs_app.state.policy["pk"] = policy_id
        keys = []
        async with (
            httpx.AsyncClient(base_url="http://codescoring.test", transport=httpx.ASGITransport(app=cs_app),
                              headers={"Authorization": "Token test-token"}) as cs_http,
            httpx.AsyncClient(base_url="http://sources.test", transport=httpx.ASGITransport(app=cs_app)) as source,
            httpx.AsyncClient(base_url=f"http://{prefix.replace(':','-')}.test", transport=transport or httpx.ASGITransport(app=dd_app),
                              headers={"Authorization": "Token dojo-test-token"}, event_hooks=hooks) as dd_http,
        ):
            cs = CodeScoringClient(cs_http, policy_id, "/children/0/value/items")
            client = DefectDojoClient(dd_http)
            async def enqueue(cves=None, enabled=True):
                request_id = await save_cve_request(redis, CveList(cves=cves or ["CVE-2026-40894", "CVE-2026-1234567"]))
                key = f"cve:request:{request_id}"
                keys.append(key)
                assert await process_request(redis, cs, key, CveRecordClient(source), AdvisoryClients(source, source), 60, enabled)
                return key
            case = SimpleNamespace(redis=redis, cs=cs_app, dd=dd_app, client=client, enqueue=enqueue,
                                   pending=pending, recheck=recheck, queue=queue,
                                   process=lambda key: process_request(redis, cs, key, CveRecordClient(source), AdvisoryClients(source, source), 60, True))
            try:
                await redis.ping()
                yield case
            finally:
                await redis.delete(pending, recheck, queue, f"cve:policy:{policy_id}:lock",
                                   *keys, *(f"{key}:lock" for key in keys))
                await redis.aclose()
    return connect


def test_pipeline_routes_two_projects_and_repeated_requests_without_duplicate_cards(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            key = await case.enqueue()
            before = await case.redis.hgetall(key)
            assert before["status"] == "ready" and before["policy_status"] == "updated"
            assert json.loads(before["defectdojo"])["status"] == "pending"
            assert await case.redis.zscore(case.queue, key) is not None
            assert not await case.redis.sismember(case.pending, key)
            assert await deliver_request(case.redis, case.client, key, "http://codescoring.test")
            assert len(case.dd.state.findings) == 2
            cards = list(case.dd.state.findings.values())
            by_test = {row["test"]: row for row in cards}
            assert by_test[10000]["vulnerability_ids"] == [{"vulnerability_id": "CVE-2026-40894"}]
            assert by_test[20000]["component_name"] == "requests"
            assert 'example/orders-api' in by_test[10000]["description"]
            assert 'example/reports-api' in by_test[20000]["description"]
            assert await case.redis.zscore(case.queue, key) is None
            result = await get_cve_request(case.redis, key.split(":")[-1])
            assert result.status == "ready" and result.defectdojo.status == "synced"
            assert all(row.finding_id for row in result.defectdojo.findings)
            second = await case.enqueue()
            assert await deliver_request(case.redis, case.client, second, "http://codescoring.test")
            assert len(case.dd.state.findings) == 2
            assert [method for method, _ in case.dd.state.writes].count("POST") == 2
            assert [method for method, _ in case.dd.state.writes].count("PATCH") == 2
    asyncio.run(scenario())


def test_missing_product_retains_partial_delivery_and_retries_after_product_is_available(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            key = await case.enqueue()
            product = case.dd.state.products.pop(200)
            assert not await deliver_request(case.redis, case.client, key, "http://codescoring.test")
            saved = await case.redis.hgetall(key)
            result = json.loads(saved["defectdojo"])
            assert saved["status"] == "ready" and saved["policy_status"] == "updated"
            assert result["status"] == "partial" and result["next_retry_at"]
            assert len(case.dd.state.findings) == 1
            assert "No exact match in /api/v2/products/" in result["findings"][1]["error"]
            assert await case.redis.zscore(case.queue, key) is not None
            case.dd.state.products[200] = product
            assert await deliver_request(case.redis, case.client, key, "http://codescoring.test")
            assert len(case.dd.state.findings) == 2
            assert len(case.dd.state.writes) == 2  # already delivered card was checkpointed, not patched again
    asyncio.run(scenario())


def test_dd_outage_does_not_change_cve_result_policy_or_discovery_recheck(dojo_case):
    async def scenario():
        async with dojo_case(transport=httpx.MockTransport(lambda r: httpx.Response(503))) as case:
            key = await case.enqueue(["CVE-2026-40894", "CVE-2099-9999999"])
            before = await case.redis.hgetall(key)
            recheck_at = await case.redis.zscore(case.recheck, key)
            assert not await deliver_request(case.redis, case.client, key, "http://codescoring.test")
            after = await case.redis.hgetall(key)
            for name in ("status", "policy_status", "alert", "revision", "next_check_at", "discovery"):
                assert before[name] == after[name]
            assert await case.redis.zscore(case.recheck, key) == recheck_at
            delivery = json.loads(after["defectdojo"])
            assert delivery["status"] == "partial" and delivery["findings"][0]["error"] == "DefectDojo HTTP 503"
            assert await case.redis.zscore(case.queue, key) is not None
    asyncio.run(scenario())


def test_response_lost_after_post_is_reconciled_by_stable_id_on_retry(dojo_case):
    first = True
    async def lose_response(response):
        nonlocal first
        if response.request.method == "POST" and first:
            first = False
            raise httpx.ReadTimeout("synthetic lost response", request=response.request)
    async def scenario():
        async with dojo_case(hooks={"response": [lose_response]}) as case:
            key = await case.enqueue(["CVE-2026-40894"])
            assert not await deliver_request(case.redis, case.client, key, "http://codescoring.test")
            assert len(case.dd.state.findings) == 1
            assert await deliver_request(case.redis, case.client, key, "http://codescoring.test")
            assert len(case.dd.state.findings) == 1
            assert [method for method, _ in case.dd.state.writes] == ["POST", "PATCH"]
    asyncio.run(scenario())


def test_two_deliveries_cannot_create_the_same_finding_concurrently(dojo_case):
    async def scenario():
        entered, release = asyncio.Event(), asyncio.Event()
        async def pause(request):
            if request.method == "POST":
                entered.set()
                await release.wait()
        async with dojo_case(hooks={"request": [pause]}) as case:
            first_key = await case.enqueue(["CVE-2026-40894"])
            second_key = await case.enqueue(["CVE-2026-40894"])
            first = asyncio.create_task(deliver_request(case.redis, case.client, first_key, "http://codescoring.test"))
            try:
                await asyncio.wait_for(entered.wait(), 2)
                assert not await deliver_request(case.redis, case.client, first_key, "http://codescoring.test")
                assert not await deliver_request(case.redis, case.client, second_key, "http://codescoring.test")
            finally:
                release.set()
                assert await first
            assert await deliver_request(case.redis, case.client, second_key, "http://codescoring.test")
            assert len(case.dd.state.findings) == 1
    asyncio.run(scenario())


def test_lost_lease_before_post_prevents_dd_write_and_checkpoint(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            key = await case.enqueue(["CVE-2026-40894"])
            before = await case.redis.hgetall(key)
            async def lose_lock(response):
                if response.request.url.path == "/api/v2/findings/":
                    await case.redis.delete(f"{key}:lock")
            case.client.http.event_hooks["response"] = [lose_lock]
            assert not await deliver_request(case.redis, case.client, key, "http://codescoring.test")
            assert case.dd.state.writes == []
            assert await case.redis.hgetall(key) == before
            assert await case.redis.zscore(case.queue, key) is not None
    asyncio.run(scenario())


def test_disabling_dd_preserves_previous_pipeline_and_does_not_enqueue(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            key = await case.enqueue(enabled=False)
            fields = await case.redis.hgetall(key)
            assert "defectdojo" not in fields and fields["status"] == "ready"
            assert await case.redis.zcard(case.queue) == 0
    asyncio.run(scenario())


def test_deleted_delivery_is_removed_without_resurrecting_request(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            key = await case.enqueue()
            await case.redis.delete(key)
            assert not await deliver_request(case.redis, case.client, key, "http://codescoring.test")
            assert not await case.redis.exists(key)
            assert await case.redis.zscore(case.queue, key) is None
    asyncio.run(scenario())


def test_unknown_severity_keeps_delivery_for_review_instead_of_creating_info_card(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            case.cs.state.discovery["findings"][0]["vulnerability"].pop("cvss3_severity")
            case.cs.state.discovery["records"] = {}
            key = await case.enqueue(["CVE-2026-40894"])
            assert not await deliver_request(case.redis, case.client, key, "http://codescoring.test")
            result = json.loads(await case.redis.hget(key, "defectdojo"))
            assert "Severity is unknown" in result["findings"][0]["error"]
            assert case.dd.state.findings == {}
    asyncio.run(scenario())


def test_lost_redis_checkpoint_after_post_does_not_create_another_card(dojo_case, monkeypatch):
    async def scenario():
        from redis.exceptions import ConnectionError
        async with dojo_case() as case:
            key = await case.enqueue(["CVE-2026-40894"])
            original = storage.RequestStore.update
            async def fail(self, fields):
                raise ConnectionError("synthetic Redis outage after DD accepted POST")
            monkeypatch.setattr(storage.RequestStore, "update", fail)
            with pytest.raises(ConnectionError):
                await deliver_request(case.redis, case.client, key, "http://codescoring.test")
            assert len(case.dd.state.findings) == 1
            assert await case.redis.zscore(case.queue, key) is not None
            monkeypatch.setattr(storage.RequestStore, "update", original)
            assert await deliver_request(case.redis, case.client, key, "http://codescoring.test")
            assert len(case.dd.state.findings) == 1
            assert [method for method, _ in case.dd.state.writes] == ["POST", "PATCH"]
    asyncio.run(scenario())


def test_new_discovery_revision_enqueues_dd_again_without_rewriting_policy(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            cve = "CVE-2099-9999999"
            key = await case.enqueue([cve])
            assert await deliver_request(case.redis, case.client, key, "http://codescoring.test")
            assert len(case.dd.state.findings) == 0
            previous = json.loads(await case.redis.hget(key, "defectdojo"))
            assert previous["revision"] == 1
            finding = case.cs.state.discovery["findings"][0]
            finding["vulnerability"]["code"] = cve
            await case.redis.hset(key, mapping={"recheck_requested": "1", "recheck_done": "[]"})
            assert await case.process(key)
            result = await case.redis.hgetall(key)
            assert result["revision"] == "2" and result["policy_status"] == "updated"
            assert json.loads(result["defectdojo"])["status"] == "pending"
            assert await case.redis.zscore(case.queue, key) is not None
            assert await deliver_request(case.redis, case.client, key, "http://codescoring.test")
            assert len(case.dd.state.findings) == 1
    asyncio.run(scenario())


@pytest.mark.parametrize("lost_path", ["/api/v2/test_types/", "/api/v2/tests/"])
def test_lost_context_creation_response_is_reconciled_without_creating_duplicates(dojo_case, lost_path):
    first = True
    async def lose_response(response):
        nonlocal first
        if response.request.method == "POST" and response.request.url.path == lost_path and first:
            first = False
            raise httpx.ReadTimeout("synthetic lost context response", request=response.request)
    async def scenario():
        async with dojo_case(hooks={"response": [lose_response]}) as case:
            del case.dd.state.tests[10000]
            del case.dd.state.test_types[1]
            key = await case.enqueue(["CVE-2026-40894"])
            assert not await deliver_request(case.redis, case.client, key, "http://codescoring.test")
            assert await case.redis.zscore(case.queue, key) is not None
            assert await deliver_request(case.redis, case.client, key, "http://codescoring.test")
            assert len(case.dd.state.findings) == 1
            assert [path for path, _ in case.dd.state.context_writes] == ["/api/v2/test_types/", "/api/v2/tests/"]
            test_id = next(iter(case.dd.state.findings.values()))["test"]
            assert case.dd.state.tests[test_id]["engagement"] == 1000
    asyncio.run(scenario())


def test_lost_lease_before_test_creation_prevents_context_and_finding_writes(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            del case.dd.state.tests[10000]
            key = await case.enqueue(["CVE-2026-40894"])
            before = await case.redis.hgetall(key)
            async def lose_lock(response):
                if response.request.url.path == "/api/v2/test_types/":
                    await case.redis.delete(f"{key}:lock")
            case.client.http.event_hooks["response"] = [lose_lock]
            assert not await deliver_request(case.redis, case.client, key, "http://codescoring.test")
            assert case.dd.state.context_writes == [] and case.dd.state.writes == []
            assert await case.redis.hgetall(key) == before
    asyncio.run(scenario())
