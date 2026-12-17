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
from service.funcs.process_cves import process_request
from service.funcs.enrich_defectdojo import enrich_request
from service.funcs.prepare_alert import format_request_result
from service.funcs.send_mattermost import ready_for_mattermost
from service.funcs.utils.domains import DEFAULT_PRIORITY_DOMAINS, priority_domains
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
    prefix = f"test:dojo-endpoints:{uuid4().hex}"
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
            client = DefectDojoClient(dd_http, priority_domains(DEFAULT_PRIORITY_DOMAINS))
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


def test_pipeline_keeps_all_alerts_and_raises_only_matching_project_priority(dojo_case):
    async def scenario():
        from copy import deepcopy
        async with dojo_case() as case:
            before = deepcopy((case.dd.state.products, case.dd.state.endpoints))
            key = await case.enqueue()
            assert await case.redis.zscore(case.queue, key) is not None
            assert await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            assert result.status == "ready" and result.policy_status == "updated"
            assert result.defectdojo.status == "checked"
            by_cve = {row.cve: row for row in result.alert.cves}
            first = by_cve["CVE-2026-40894"]
            second = by_cve["CVE-2026-1234567"]
            assert first.matches[0].alert_priority == "high" and second.matches[0].alert_priority == "normal"
            assert first.matches[0].defectdojo.check_status == second.matches[0].defectdojo.check_status == "checked"
            assert {row.host for row in first.matches[0].defectdojo.matching_domains} == {"api.goldapple.ru", "plaid-orders.goldapple.kz"}
            assert second.matches[0].defectdojo.matching_domains == [] and second.matches
            assert await case.redis.zscore(case.queue, key) is None
            assert before == (case.dd.state.products, case.dd.state.endpoints)
            assert len(case.dd.state.requests) == 4 and all(method == "GET" for method, _, _ in case.dd.state.requests)
            count = len(case.dd.state.requests)
            assert await enrich_request(case.redis, case.client, key)
            assert len(case.dd.state.requests) == count
            new_key = await case.enqueue()
            assert await enrich_request(case.redis, case.client, new_key)
            assert before == (case.dd.state.products, case.dd.state.endpoints)
    asyncio.run(scenario())


@pytest.mark.parametrize("problem", ["missing", "duplicate"])
def test_missing_or_duplicate_product_is_logged_and_not_retried_for_request(dojo_case, caplog, problem):
    async def scenario():
        async with dojo_case() as case:
            key = await case.enqueue(["CVE-2026-40894"])
            product = case.dd.state.products[100]
            if problem == "missing":
                del case.dd.state.products[100]
            else:
                case.dd.state.products[300] = {**product, "id": 300}
            assert not await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            assert result.alert.cves[0].matches and result.alert.cves[0].matches[0].alert_priority == "normal"
            assert result.alert.cves[0].matches[0].defectdojo.check_status == "skipped"
            assert result.defectdojo.skipped_project_count == 1 and result.defectdojo.next_retry_at is None
            assert await case.redis.zscore(case.queue, key) is None
            count = len(case.dd.state.requests)
            case.dd.state.products[100] = product
            case.dd.state.products.pop(300, None)
            assert not await enrich_request(case.redis, case.client, key)
            assert len(case.dd.state.requests) == count
            assert "example/orders-api" in caplog.text and "further lookup stopped" in caplog.text
            new_key = await case.enqueue(["CVE-2026-40894"])
            assert await enrich_request(case.redis, case.client, new_key)
    asyncio.run(scenario())


def test_dd_outage_does_not_change_base_alert_policy_or_cve_recheck_and_schedules_retry(dojo_case):
    async def scenario():
        async with dojo_case(transport=httpx.MockTransport(lambda request: httpx.Response(503))) as case:
            key = await case.enqueue(["CVE-2026-40894", "CVE-2099-9999999"])
            before = await case.redis.hgetall(key)
            recheck_at = await case.redis.zscore(case.recheck, key)
            assert not await enrich_request(case.redis, case.client, key)
            after = await case.redis.hgetall(key)
            for field in ["status", "policy_status", "alert", "revision", "next_check_at", "discovery"]:
                assert before[field] == after[field]
            assert await case.redis.zscore(case.recheck, key) == recheck_at
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            assert result.status == "ready" and len(result.alert.cves) == 2
            assert result.defectdojo.status == "partial" and result.defectdojo.next_retry_at
            assert result.alert.cves[0].matches[0].defectdojo.error == "DefectDojo HTTP 503"
            assert result.alert.cves[0].matches[0].defectdojo.check_status == "error"
            assert await case.redis.zscore(case.queue, key) is not None
    asyncio.run(scenario())


def test_temporary_read_failure_recovers_and_does_not_repeat_checked_projects(dojo_case):
    first = True
    async def fail_once(request):
        nonlocal first
        if request.url.path == "/api/v2/endpoints/" and request.url.params["product"] == "200" and first:
            first = False
            raise httpx.ReadTimeout("synthetic temporary read failure", request=request)
    async def scenario():
        async with dojo_case(hooks={"request": [fail_once]}) as case:
            key = await case.enqueue()
            assert not await enrich_request(case.redis, case.client, key)
            assert await enrich_request(case.redis, case.client, key)
            assert sum(path == "/api/v2/products/" and params.get("name_exact") == "example/orders-api"
                       for _, path, params in case.dd.state.requests) == 1
            assert await case.redis.zscore(case.queue, key) is None
    asyncio.run(scenario())


def test_cves_in_one_project_share_one_read_and_need_no_known_severity(dojo_case):
    async def scenario():
        from copy import deepcopy
        async with dojo_case() as case:
            first = case.cs.state.discovery["findings"][0]
            first["vulnerability"].pop("cvss3_severity", None)
            second = deepcopy(first)
            second["vulnerability"]["code"] = "CVE-2026-7654321"
            case.cs.state.discovery["findings"].append(second)
            key = await case.enqueue(["CVE-2026-40894", "CVE-2026-7654321"])
            assert await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            assert len(case.dd.state.requests) == 2 and result.defectdojo.project_count == 1
            assert len(result.alert.cves) == 2 and all(row.matches[0].alert_priority == "high" for row in result.alert.cves)
    asyncio.run(scenario())


def test_skipped_project_does_not_get_retried_while_other_project_recovers(dojo_case):
    first = True
    async def fail_once(request):
        nonlocal first
        if request.url.path == "/api/v2/products/" and request.url.params["name_exact"] == "example/orders-api" and first:
            first = False
            raise httpx.ConnectError("synthetic outage", request=request)
    async def scenario():
        async with dojo_case(hooks={"request": [fail_once]}) as case:
            del case.dd.state.products[200]
            key = await case.enqueue()
            assert not await enrich_request(case.redis, case.client, key)
            assert await case.redis.zscore(case.queue, key) is not None
            assert not await enrich_request(case.redis, case.client, key)
            assert await case.redis.zscore(case.queue, key) is None
            result = json.loads(await case.redis.hget(key, "defectdojo_endpoints"))
            assert {row["status"] for row in result["projects"]} == {"checked", "skipped"}
            assert sum(path == "/api/v2/products/" and params.get("name_exact") == "example/reports-api"
                       for _, path, params in case.dd.state.requests) == 1
    asyncio.run(scenario())


def test_new_revision_preserves_high_priority_as_stale_until_successful_refresh(dojo_case):
    async def scenario():
        from copy import deepcopy
        async with dojo_case() as case:
            key = await case.enqueue(["CVE-2026-40894", "CVE-2099-9999999"])
            assert await enrich_request(case.redis, case.client, key)
            finding = deepcopy(case.cs.state.discovery["findings"][0])
            finding["vulnerability"]["code"] = "CVE-2099-9999999"
            case.cs.state.discovery["findings"].append(finding)
            await case.redis.hset(key, mapping={"recheck_requested": "1", "recheck_done": "[]"})
            assert await case.process(key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            assert result.revision == 2 and result.defectdojo.status == "pending"
            assert all(row.matches[0].alert_priority == "high" for row in result.alert.cves)
            assert all(row.matches[0].defectdojo.using_previous_result and row.matches[0].defectdojo.check_status == "pending" for row in result.alert.cves)
            case.dd.state.endpoints = {}
            assert await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            assert all(row.matches[0].alert_priority == "normal" for row in result.alert.cves)
            assert all(not row.matches[0].defectdojo.using_previous_result for row in result.alert.cves)
    asyncio.run(scenario())


def test_new_revision_does_not_repeat_missing_product_lookup(dojo_case):
    async def scenario():
        from copy import deepcopy
        async with dojo_case() as case:
            del case.dd.state.products[100]
            key = await case.enqueue(["CVE-2026-40894", "CVE-2099-9999999"])
            assert not await enrich_request(case.redis, case.client, key)
            count = len(case.dd.state.requests)
            finding = deepcopy(case.cs.state.discovery["findings"][0])
            finding["vulnerability"]["code"] = "CVE-2099-9999999"
            case.cs.state.discovery["findings"].append(finding)
            await case.redis.hset(key, mapping={"recheck_requested": "1", "recheck_done": "[]"})
            assert await case.process(key)
            assert not await enrich_request(case.redis, case.client, key)
            assert len(case.dd.state.requests) == count and await case.redis.zscore(case.queue, key) is None
    asyncio.run(scenario())


def test_empty_matches_do_not_query_dd_and_do_not_remove_the_cve(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            key = await case.enqueue(["CVE-2099-9999999"])
            assert await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            assert result.defectdojo.status == "checked" and result.defectdojo.project_count == 0
            assert len(result.alert.cves) == 1 and result.alert.cves[0].matches == []
            assert case.dd.state.requests == []
    asyncio.run(scenario())


def test_disabled_dd_preserves_base_pipeline_and_does_not_enqueue(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            key = await case.enqueue(enabled=False)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            assert result.status == "ready" and result.defectdojo is None
            assert all(match.defectdojo.check_status == "disabled" for row in result.alert.cves for match in row.matches)
            assert await case.redis.zcard(case.queue) == 0
    asyncio.run(scenario())


def test_deleted_job_is_not_resurrected_and_queue_member_is_removed(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            key = await case.enqueue()
            await case.redis.delete(key)
            assert not await enrich_request(case.redis, case.client, key)
            assert not await case.redis.exists(key) and await case.redis.zscore(case.queue, key) is None
    asyncio.run(scenario())


def test_concurrent_checks_are_protected_by_the_request_lease(dojo_case):
    async def scenario():
        entered, release = asyncio.Event(), asyncio.Event()
        async def pause(request):
            if request.url.path == "/api/v2/products/":
                entered.set()
                await release.wait()
        async with dojo_case(hooks={"request": [pause]}) as case:
            key = await case.enqueue(["CVE-2026-40894"])
            first = asyncio.create_task(enrich_request(case.redis, case.client, key))
            try:
                await asyncio.wait_for(entered.wait(), 2)
                assert not await enrich_request(case.redis, case.client, key)
            finally:
                release.set()
                assert await first
            assert len(case.dd.state.requests) == 2
    asyncio.run(scenario())


def test_lost_lease_prevents_old_owner_from_saving_endpoint_results(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            key = await case.enqueue(["CVE-2026-40894"])
            before = await case.redis.hgetall(key)
            async def lose_lock(response):
                if response.request.url.path == "/api/v2/endpoints/":
                    await case.redis.delete(f"{key}:lock")
            case.client.http.event_hooks["response"] = [lose_lock]
            assert not await enrich_request(case.redis, case.client, key)
            assert await case.redis.hgetall(key) == before
            assert await case.redis.zscore(case.queue, key) is not None
    asyncio.run(scenario())


def test_lost_checkpoint_retains_job_and_retry_repeats_only_read_operations(dojo_case, monkeypatch):
    async def scenario():
        from redis.exceptions import ConnectionError
        async with dojo_case() as case:
            key = await case.enqueue(["CVE-2026-40894"])
            original = storage.RequestStore.update
            async def fail(self, fields):
                raise ConnectionError("synthetic lost checkpoint")
            monkeypatch.setattr(storage.RequestStore, "update", fail)
            with pytest.raises(ConnectionError):
                await enrich_request(case.redis, case.client, key)
            assert await case.redis.zscore(case.queue, key) is not None
            monkeypatch.setattr(storage.RequestStore, "update", original)
            assert await enrich_request(case.redis, case.client, key)
            assert all(method == "GET" for method, _, _ in case.dd.state.requests)
    asyncio.run(scenario())


def test_legacy_card_queue_is_read_as_a_new_endpoint_check_without_any_dd_writes(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            key = await case.enqueue()
            await case.redis.hdel(key, "defectdojo_endpoints")
            await case.redis.hset(key, "defectdojo", json.dumps({"status": "synced", "revision": 1,
                "findings": [{"finding_id": 123, "test_id": 10000}]}))
            assert await enrich_request(case.redis, case.client, key)
            result = await get_cve_request(case.redis, key.split(":")[-1])
            assert result.defectdojo.status == "checked" and len(result.defectdojo.projects) == 2
            assert all(method == "GET" for method, _, _ in case.dd.state.requests)
    asyncio.run(scenario())


def test_domain_rule_change_rechecks_project_instead_of_using_old_cached_priority(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            key = await case.enqueue(["CVE-2026-40894"])
            assert await enrich_request(case.redis, case.client, key)
            case.client.domains = ("example.test",)
            assert await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            assert result.alert.cves[0].matches[0].alert_priority == "normal"
            assert result.alert.cves[0].matches[0].defectdojo.matching_domains == []
            assert len(case.dd.state.requests) == 4
    asyncio.run(scenario())


def test_transient_refresh_failure_keeps_previous_high_priority_explicitly_stale(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            key = await case.enqueue(["CVE-2026-40894"])
            assert await enrich_request(case.redis, case.client, key)
            saved = json.loads(await case.redis.hget(key, "defectdojo_endpoints"))
            saved["projects"][0]["revision"] = 0
            await case.redis.hset(key, "defectdojo_endpoints", json.dumps(saved))
            async def fail(request):
                raise httpx.ReadTimeout("synthetic refresh failure", request=request)
            case.client.http.event_hooks["request"] = [fail]
            assert not await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            match = result.alert.cves[0].matches[0]
            assert match.alert_priority == "high" and match.defectdojo.check_status == "error" and match.defectdojo.using_previous_result
            assert result.defectdojo.next_retry_at
    asyncio.run(scenario())


def test_domain_rule_change_resumes_each_project_after_interrupted_checkpoint(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            key = await case.enqueue()
            assert await enrich_request(case.redis, case.client, key)
            case.client.domains = ("example.test",)
            async def interrupt(request):
                if request.url.path == "/api/v2/products/" and request.url.params["name_exact"] == "example/reports-api":
                    raise RuntimeError("synthetic process interruption")
            case.client.http.event_hooks["request"] = [interrupt]
            with pytest.raises(RuntimeError):
                await enrich_request(case.redis, case.client, key)
            case.client.http.event_hooks["request"] = []
            assert await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            by_cve = {row.cve: row for row in result.alert.cves}
            assert by_cve["CVE-2026-40894"].matches[0].alert_priority == "normal"
            assert by_cve["CVE-2026-1234567"].matches[0].alert_priority == "high"
    asyncio.run(scenario())


@pytest.mark.parametrize("external,domain,expected,reasons", [
    ("TRUE", False, "normal", []),
    ("TRUE", True, "high", ["endpoint_domain"]),
    ("FALSE", True, "high", ["endpoint_domain"]),
    ("FALSE", False, "normal", []),
    (None, True, "high", ["endpoint_domain"]),
    (None, False, "normal", []),
])
def test_endpoint_domain_sets_priority_after_metadata_read(dojo_case, external, domain, expected, reasons):
    async def scenario():
        async with dojo_case() as case:
            metadata = [{"name": "DEPLOYED_REGIONS", "value": "RU,BY,KZ"}, {"name": "INTERNAL", "value": "TRUE"}]
            if external is not None:
                metadata.append({"name": "EXTERNAL", "value": external})
            case.dd.state.products[100]["product_meta"] = metadata
            if not domain:
                case.dd.state.endpoints = {}
            key = await case.enqueue(["CVE-2026-40894"])
            assert await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            match = result.alert.cves[0].matches[0]
            assert match.alert_priority == expected
            assert match.alert_priority_reasons == reasons and match.deployed_regions == ["RU", "BY", "KZ"]
            assert match.external is (True if external == "TRUE" else False if external == "FALSE" else None)
            context = result.alert.cves[0].matches[0].defectdojo
            assert context.metadata_status == context.endpoints_status == "checked"
            assert all(method == "GET" for method, _, _ in case.dd.state.requests)
    asyncio.run(scenario())


@pytest.mark.parametrize("regions,expected_hosts", [
    ("RU", {"api.goldapple.ru"}),
    ("KZ", {"plaid-orders.goldapple.kz"}),
    ("AE,SA,QA", set()),
    ("RU,CN", {"api.goldapple.ru"}),
    ("CN", {"api.goldapple.ru", "plaid-orders.goldapple.kz"}),
    ("", {"api.goldapple.ru", "plaid-orders.goldapple.kz"}),
    (None, {"api.goldapple.ru", "plaid-orders.goldapple.kz"}),
])
def test_metadata_regions_limit_endpoint_matching_or_use_defaults(dojo_case, regions, expected_hosts):
    async def scenario():
        async with dojo_case() as case:
            metadata = [{"name": "EXTERNAL", "value": "TRUE"}]
            if regions is not None:
                metadata.append({"name": "DEPLOYED_REGIONS", "value": regions})
            case.dd.state.products[100]["product_meta"] = metadata
            key = await case.enqueue(["CVE-2026-40894"])
            assert await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            match = result.alert.cves[0].matches[0]
            assert {row.host for row in match.defectdojo.matching_domains} == expected_hosts
            assert match.alert_priority == ("high" if expected_hosts else "normal")
            assert match.external is True
            assert [path for _, path, _ in case.dd.state.requests] == [
                "/api/v2/products/", "/api/v2/endpoints/",
            ]
    asyncio.run(scenario())


@pytest.mark.parametrize("metadata", [
    None, [], [{"name": "DEPLOYED_REGIONS", "value": None}],
    [{"name": "DEPLOYED_REGIONS", "value": "не указано"}],
])
def test_optional_metadata_uses_default_regions_and_completes(dojo_case, metadata):
    async def scenario():
        async with dojo_case() as case:
            case.dd.state.products[100]["product_meta"] = metadata
            key = await case.enqueue(["CVE-2026-40894"])
            assert await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            match = result.alert.cves[0].matches[0]
            assert match.alert_priority == "high" and match.external is None
            assert match.deployed_regions == [] and match.defectdojo.metadata_status == "checked"
            assert match.defectdojo.matching_endpoint_count == 2
            assert result.defectdojo.next_retry_at is None
            assert ready_for_mattermost(result, require_defectdojo=True)
    asyncio.run(scenario())


def test_invalid_regions_use_defaults_and_retain_metadata_error(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            case.dd.state.products[100]["product_meta"] = [{"name": "DEPLOYED_REGIONS", "value": "RU,invalid"}]
            key = await case.enqueue(["CVE-2026-40894"])
            assert not await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            match = result.alert.cves[0].matches[0]
            assert match.alert_priority == "high" and match.defectdojo.matching_endpoint_count == 2
            assert match.defectdojo.metadata_status == "error" and result.defectdojo.next_retry_at
    asyncio.run(scenario())


def test_changed_regions_exclude_previous_endpoints_during_refresh_failure(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            case.dd.state.products[100]["product_meta"] = [{"name": "DEPLOYED_REGIONS", "value": "RU"}]
            key = await case.enqueue(["CVE-2026-40894"])
            assert await enrich_request(case.redis, case.client, key)
            saved = json.loads(await case.redis.hget(key, "defectdojo_endpoints"))
            saved["projects"][0]["revision"] = 0
            await case.redis.hset(key, "defectdojo_endpoints", json.dumps(saved))
            case.dd.state.products[100]["product_meta"] = [{"name": "DEPLOYED_REGIONS", "value": "KZ"}]
            async def fail(request):
                if request.url.path == "/api/v2/endpoints/":
                    raise httpx.ReadTimeout("synthetic endpoint failure", request=request)
            case.client.http.event_hooks["request"] = [fail]
            assert not await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            match = result.alert.cves[0].matches[0]
            assert match.deployed_regions == ["KZ"] and match.alert_priority == "normal"
            assert match.defectdojo.matching_domains == [] and match.defectdojo.endpoints_status == "error"
            assert result.defectdojo.next_retry_at
    asyncio.run(scenario())


def test_external_field_is_retained_during_endpoint_read_failure_with_retry(dojo_case):
    async def fail(request):
        if request.url.path == "/api/v2/endpoints/":
            raise httpx.ReadTimeout("synthetic endpoint failure", request=request)
    async def scenario():
        async with dojo_case(hooks={"request": [fail]}) as case:
            case.dd.state.products[100]["product_meta"] = [{"name": "EXTERNAL", "value": "TRUE"}]
            key = await case.enqueue(["CVE-2026-40894"])
            assert not await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            match = result.alert.cves[0].matches[0]
            assert match.alert_priority == "normal" and match.alert_priority_reasons == []
            assert match.external is True
            context = result.alert.cves[0].matches[0].defectdojo
            assert context.metadata_status == "checked" and context.endpoints_status == "error"
            assert result.defectdojo.next_retry_at and await case.redis.zscore(case.queue, key) is not None
    asyncio.run(scenario())


def test_domain_positive_survives_invalid_external_metadata_with_retry(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            case.dd.state.products[100]["product_meta"] = [{"name": "EXTERNAL", "value": "UNKNOWN"}]
            key = await case.enqueue(["CVE-2026-40894"])
            assert not await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            assert result.alert.cves[0].matches[0].alert_priority == "high" and result.alert.cves[0].matches[0].alert_priority_reasons == ["endpoint_domain"]
            context = result.alert.cves[0].matches[0].defectdojo
            assert result.alert.cves[0].matches[0].external is None and context.metadata_status == "error" and context.endpoints_status == "checked"
            assert result.defectdojo.next_retry_at
    asyncio.run(scenario())


def test_invalid_metadata_and_no_domain_leave_the_ordinary_alert_available(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            case.dd.state.products[100]["product_meta"] = {}
            case.dd.state.endpoints = {}
            key = await case.enqueue(["CVE-2026-40894"])
            assert not await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            assert result.status == "ready" and result.alert.cves[0].matches and result.alert.cves[0].matches[0].alert_priority == "normal"
            assert result.alert.cves[0].matches[0].defectdojo.metadata_status == "error" and result.defectdojo.next_retry_at
    asyncio.run(scenario())


def test_previous_priority_rule_cache_is_refreshed(dojo_case):
    async def scenario():
        async with dojo_case() as case:
            key = await case.enqueue(["CVE-2026-40894"])
            assert await enrich_request(case.redis, case.client, key)
            saved = json.loads(await case.redis.hget(key, "defectdojo_endpoints"))
            saved["projects"][0]["priority_rule"] = "external_or_domain_v1"
            await case.redis.hset(key, "defectdojo_endpoints", json.dumps(saved))
            case.dd.state.products[100]["product_meta"] = [{"name": "EXTERNAL", "value": "TRUE"}]
            case.dd.state.endpoints = {}
            assert await enrich_request(case.redis, case.client, key)
            result = format_request_result(await get_cve_request(case.redis, key.split(":")[-1]))
            match = result.alert.cves[0].matches[0]
            assert match.external is True and match.alert_priority == "normal"
            assert match.alert_priority_reasons == []
    asyncio.run(scenario())
