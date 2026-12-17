import asyncio
from contextlib import asynccontextmanager
from copy import deepcopy
import os
from types import SimpleNamespace
from urllib.parse import urlsplit
from uuid import uuid4
import httpx
import pytest
from redis.asyncio import Redis
from redis.exceptions import ConnectionError as RedisConnectionError
from dev.mock_codescoring import create_mock_app as create_cs
from dev.mock_defectdojo import create_mock_app as create_dd
from dev.mock_mattermost import create_mock_app as create_mm
from service.codescoring import CodeScoringClient
from service.defectdojo import DefectDojoClient
from service.funcs.enrich_defectdojo import enrich_request
from service.funcs.prepare_alert import format_request_result
from service.funcs.process_cves import process_request
from service.funcs.send_mattermost import send_mattermost
from service.funcs.utils.advisories import AdvisoryClients
from service.funcs.utils.cve_records import CveRecordClient
from service.funcs.utils.domains import DEFAULT_PRIORITY_DOMAINS, priority_domains
from service.funcs.utils.leases import LeaseLost
from service.mattermost import MattermostClient
from service.schemas import CveList
from service.storage import get_cve_request, save_cve_request
import service.storage as storage
import service.funcs.send_mattermost as sender


@pytest.fixture
def mattermost_case(monkeypatch):
    url = os.getenv("CVE_TEST_REDIS_URL")
    if not url:
        pytest.skip("Set CVE_TEST_REDIS_URL to an isolated local Redis")
    assert urlsplit(url).hostname in {"localhost", "127.0.0.1", "::1"}
    prefix = "test:mattermost:" + uuid4().hex
    queues = {name: prefix + ":" + name for name in [
        "PENDING_REQUESTS_KEY", "RECHECK_REQUESTS_KEY", "DEFECTDOJO_PENDING_KEY", "MATTERMOST_PENDING_KEY",
    ]}
    for name, value in queues.items():
        monkeypatch.setattr(storage, name, value)
    monkeypatch.setattr(sender, "MATTERMOST_PENDING_KEY", queues["MATTERMOST_PENDING_KEY"])

    @asynccontextmanager
    async def connect():
        redis = Redis.from_url(url, decode_responses=True)
        cs_app, dd_app, mm_app = create_cs(), create_dd(), create_mm()
        policy_id = uuid4().int
        cs_app.state.policy["pk"] = policy_id
        keys = []
        async with (
            httpx.AsyncClient(base_url="http://cs.test", transport=httpx.ASGITransport(app=cs_app),
                              headers={"Authorization": "Token test-token"}) as cs_http,
            httpx.AsyncClient(base_url="http://sources.test", transport=httpx.ASGITransport(app=cs_app)) as source,
            httpx.AsyncClient(base_url=f"http://dd-{prefix.replace(':', '-')}.test", transport=httpx.ASGITransport(app=dd_app),
                              headers={"Authorization": "Token dojo-test-token"}) as dd_http,
            httpx.AsyncClient(base_url=f"http://mm-{prefix.replace(':', '-')}.test", transport=httpx.ASGITransport(app=mm_app)) as mm_http,
        ):
            codescoring = CodeScoringClient(cs_http, policy_id, "/children/0/value/items")
            records, advisories = CveRecordClient(source), AdvisoryClients(source, source)
            dd_client = DefectDojoClient(dd_http, priority_domains(DEFAULT_PRIORITY_DOMAINS))
            mm_client = MattermostClient(mm_http, str(mm_http.base_url.join("/hooks/test-hook")))
            async def process(key, dd=True, mm=True):
                return await process_request(redis, codescoring, key, records, advisories, 60, dd, mm)
            async def enqueue(dd=True, mm=True):
                request_id = await save_cve_request(redis, CveList(cves=["CVE-2026-40894", "CVE-2099-9999999"]))
                key = "cve:request:" + request_id
                keys.append(key)
                assert await process(key, dd, mm)
                return key
            case = SimpleNamespace(
                redis=redis, cs=cs_app, dd=dd_app, mm=mm_app, mm_http=mm_http, dd_http=dd_http,
                dd_client=dd_client, client=mm_client, enqueue=enqueue, process=process,
                pending=queues["MATTERMOST_PENDING_KEY"],
            )
            try:
                await redis.ping()
                yield case
            finally:
                await redis.delete(*queues.values(), f"cve:policy:{policy_id}:lock",
                                   *keys, *(key + ":lock" for key in keys))
                await redis.aclose()
    return connect


async def result_for(case, key):
    return format_request_result(await get_cve_request(case.redis, key.removeprefix("cve:request:")))


def test_result_and_notification_schedule_are_saved_together(mattermost_case):
    async def scenario():
        async with mattermost_case() as case:
            key = await case.enqueue()
            result = await result_for(case, key)
            assert result.status == "ready" and result.mattermost.status == "pending"
            assert result.mattermost.revision == result.revision == 1
            assert await case.redis.zscore(case.pending, key) is not None
            assert case.mm.state.messages == []
    asyncio.run(scenario())


def test_notification_waits_for_dd_then_sends_saved_cve_project_data(mattermost_case):
    async def scenario():
        async with mattermost_case() as case:
            key = await case.enqueue()
            assert not await send_mattermost(case.redis, case.client, key, True, 1)
            waiting = await result_for(case, key)
            assert waiting.mattermost.status == "waiting_data" and waiting.mattermost.attempts == 0
            assert case.mm.state.messages == []
            assert await enrich_request(case.redis, case.dd_client, key)
            assert await send_mattermost(case.redis, case.client, key, True, 1)
            result = await result_for(case, key)
            assert result.mattermost.status == "sent" and result.mattermost.sent_at
            assert result.mattermost.attempts == 1 and result.mattermost.next_retry_at is None
            assert await case.redis.zscore(case.pending, key) is None
            text = case.mm.state.messages[0]["text"]
            assert all(value in text for value in ["CVE-2026-40894", "CVE-2099-9999999", "high",
                                                   "opentelemetry.api", "example/orders-api", "api.goldapple.ru"])
            assert await send_mattermost(case.redis, case.client, key, True)
            assert len(case.mm.state.messages) == 1
    asyncio.run(scenario())


def test_disabled_dd_allows_direct_notification_and_empty_webhook_preserves_pipeline(mattermost_case):
    async def scenario():
        async with mattermost_case() as case:
            key = await case.enqueue(dd=False)
            assert await send_mattermost(case.redis, case.client, key, False)
            assert len(case.mm.state.messages) == 1
            disabled = await case.enqueue(dd=False, mm=False)
            result = await result_for(case, disabled)
            assert result.mattermost is None and await case.redis.zscore(case.pending, disabled) is None
    asyncio.run(scenario())


def test_terminal_dd_skip_is_reported_in_notification(mattermost_case):
    async def scenario():
        async with mattermost_case() as case:
            del case.dd.state.products[100]
            key = await case.enqueue()
            assert not await enrich_request(case.redis, case.dd_client, key)
            assert await send_mattermost(case.redis, case.client, key, True)
            assert "skipped" in case.mm.state.messages[0]["text"]
            assert "Product not found" in case.mm.state.messages[0]["text"]
    asyncio.run(scenario())


def test_dd_outage_delays_notification_until_successful_retry(mattermost_case):
    async def scenario():
        async with mattermost_case() as case:
            key = await case.enqueue()
            async def fail(request):
                raise httpx.ReadTimeout("synthetic DD outage", request=request)
            case.dd_http.event_hooks["request"] = [fail]
            assert not await enrich_request(case.redis, case.dd_client, key)
            assert not await send_mattermost(case.redis, case.client, key, True)
            assert case.mm.state.messages == []
            case.dd_http.event_hooks["request"] = []
            assert await enrich_request(case.redis, case.dd_client, key)
            assert await send_mattermost(case.redis, case.client, key, True)
            assert len(case.mm.state.messages) == 1
    asyncio.run(scenario())


def test_webhook_outage_retains_notification_and_retries_without_repeating_pipeline(mattermost_case):
    async def scenario():
        async with mattermost_case() as case:
            key = await case.enqueue(dd=False)
            policy = deepcopy(case.cs.state.policy)
            case.mm.state.failures = 1
            assert not await send_mattermost(case.redis, case.client, key, False, 1)
            failed = await result_for(case, key)
            assert failed.mattermost.status == "error" and failed.mattermost.last_error == "Mattermost HTTP 503"
            assert failed.mattermost.next_retry_at and failed.mattermost.attempts == 1
            assert await case.redis.zscore(case.pending, key) is not None
            assert await send_mattermost(case.redis, case.client, key, False, 1)
            result = await result_for(case, key)
            assert result.status == "ready" and result.policy_status == "updated"
            assert result.mattermost.status == "sent" and result.mattermost.attempts == 2
            assert case.cs.state.policy == policy and len(case.mm.state.messages) == 1
    asyncio.run(scenario())


def test_concurrent_notification_tasks_send_one_webhook(mattermost_case):
    async def scenario():
        async with mattermost_case() as case:
            key = await case.enqueue(dd=False)
            entered, finish = asyncio.Event(), asyncio.Event()
            async def pause(request):
                entered.set()
                await finish.wait()
            case.mm_http.event_hooks["request"] = [pause]
            first = asyncio.create_task(send_mattermost(case.redis, case.client, key, False))
            await asyncio.wait_for(entered.wait(), 2)
            try:
                assert not await send_mattermost(case.redis, case.client, key, False)
            finally:
                finish.set()
                assert await first
            assert len(case.mm.state.messages) == 1
    asyncio.run(scenario())


def test_lost_lease_prevents_webhook_send(mattermost_case, monkeypatch):
    async def scenario():
        async with mattermost_case() as case:
            key = await case.enqueue(dd=False)
            async def lost(self):
                raise LeaseLost("synthetic lost ownership")
            monkeypatch.setattr(storage.RequestStore, "ensure_owned", lost)
            assert not await send_mattermost(case.redis, case.client, key, False)
            assert case.mm.state.messages == [] and await case.redis.zscore(case.pending, key) is not None
    asyncio.run(scenario())


def test_changed_recheck_result_sends_updated_alert_and_unchanged_recheck_is_suppressed(mattermost_case):
    async def scenario():
        async with mattermost_case() as case:
            key = await case.enqueue(dd=False)
            assert await send_mattermost(case.redis, case.client, key, False)
            first = await result_for(case, key)
            await case.redis.hset(key, mapping={"recheck_requested": "1", "recheck_done": "[]"})
            assert await case.process(key, dd=False)
            same = await result_for(case, key)
            assert same.revision == first.revision and same.mattermost.status == "sent"
            assert await case.redis.zscore(case.pending, key) is None
            finding = deepcopy(case.cs.state.discovery["findings"][0])
            finding["vulnerability"]["code"] = "CVE-2099-9999999"
            case.cs.state.discovery["findings"].append(finding)
            await case.redis.hset(key, mapping={"recheck_requested": "1", "recheck_done": "[]"})
            assert await case.process(key, dd=False)
            changed = await result_for(case, key)
            assert changed.revision == first.revision + 1 and changed.mattermost.status == "pending"
            assert await send_mattermost(case.redis, case.client, key, False)
            assert len(case.mm.state.messages) == 2
            assert case.mm.state.messages[0] != case.mm.state.messages[1]
    asyncio.run(scenario())


def test_missing_request_is_removed_from_notification_schedule(mattermost_case):
    async def scenario():
        async with mattermost_case() as case:
            key = await case.enqueue(dd=False)
            await case.redis.delete(key)
            assert await send_mattermost(case.redis, case.client, key, False)
            assert await case.redis.zscore(case.pending, key) is None and case.mm.state.messages == []
    asyncio.run(scenario())


def test_missing_redis_confirmation_keeps_delivery_pending_for_retry(mattermost_case, monkeypatch):
    async def scenario():
        async with mattermost_case() as case:
            key = await case.enqueue(dd=False)
            evaluate = case.redis.eval
            async def fail_completion(script, *args):
                if script == storage.FINISH_PENDING_SCRIPT:
                    raise RedisConnectionError("synthetic acknowledgement storage failure")
                return await evaluate(script, *args)
            monkeypatch.setattr(case.redis, "eval", fail_completion)
            with pytest.raises(RedisConnectionError):
                await send_mattermost(case.redis, case.client, key, False)
            assert len(case.mm.state.messages) == 1
            result = await result_for(case, key)
            assert result.mattermost.status == "pending" and result.mattermost.sent_at is None
            assert await case.redis.zscore(case.pending, key) is not None
            monkeypatch.setattr(case.redis, "eval", evaluate)
            assert await send_mattermost(case.redis, case.client, key, False)
            assert len(case.mm.state.messages) == 2
            assert (await result_for(case, key)).mattermost.status == "sent"
    asyncio.run(scenario())


def test_channel_change_is_accounted_for_when_delivery_is_rescheduled(mattermost_case):
    async def scenario():
        async with mattermost_case() as case:
            key = await case.enqueue(dd=False)
            case.client.channel = "first-channel"
            assert await send_mattermost(case.redis, case.client, key, False)
            first_hash = await case.redis.hget(key, "mattermost_message_hash")
            await case.redis.zadd(case.pending, {key: 0})
            case.client.channel = "second-channel"
            assert await send_mattermost(case.redis, case.client, key, False)
            assert await case.redis.hget(key, "mattermost_message_hash") != first_hash
            assert [payload["channel"] for payload in case.mm.state.messages] == ["first-channel", "second-channel"]
            assert case.mm.state.messages[0]["text"] == case.mm.state.messages[1]["text"]
            assert await send_mattermost(case.redis, case.client, key, False)
            assert len(case.mm.state.messages) == 2
    asyncio.run(scenario())
