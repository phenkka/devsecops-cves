import asyncio
from contextlib import asynccontextmanager
import os
from types import SimpleNamespace
from unittest.mock import MagicMock
from urllib.parse import urlsplit
from uuid import uuid4
import pytest
from kombu.exceptions import OperationalError
from redis.asyncio import Redis
from service.funcs.utils.delivery import DELIVERY_TTL, UPDATE_DELIVERY, delivery_key, enqueue_request


@pytest.fixture
def delivery_case():
    url = os.getenv("CVE_TEST_REDIS_URL")
    if not url:
        pytest.skip("Set CVE_TEST_REDIS_URL to an isolated local Redis")
    assert urlsplit(url).hostname in {"localhost", "127.0.0.1", "::1"}
    @asynccontextmanager
    async def connect():
        redis = Redis.from_url(url, decode_responses=True)
        request_id = str(uuid4())
        task = SimpleNamespace(name="service.tasks.process_cves", apply_async=MagicMock())
        try:
            yield redis, request_id, task
        finally:
            await redis.delete(delivery_key(task.name, request_id), delivery_key("service.tasks.check_defectdojo", request_id))
            await redis.aclose()
    return connect


def test_concurrent_publishers_put_only_one_message_per_request(delivery_case):
    async def scenario():
        async with delivery_case() as (redis, request_id, task):
            results = await asyncio.gather(*(enqueue_request(redis, task, request_id) for _ in range(50)))
            assert sum(results) == 1 and task.apply_async.call_count == 1
            key = delivery_key(task.name, request_id)
            assert await redis.get(key) == task.apply_async.call_args.kwargs["task_id"]
            assert 0 < await redis.ttl(key) <= DELIVERY_TTL
    asyncio.run(scenario())


def test_failed_publication_releases_only_its_reservation(delivery_case):
    async def scenario():
        async with delivery_case() as (redis, request_id, task):
            task.apply_async.side_effect = OperationalError("synthetic broker failure")
            with pytest.raises(OperationalError):
                await enqueue_request(redis, task, request_id)
            assert not await redis.exists(delivery_key(task.name, request_id))
            task.apply_async.side_effect = None
            assert await enqueue_request(redis, task, request_id)
    asyncio.run(scenario())


def test_stale_delivery_cannot_extend_or_release_new_owners_marker(delivery_case):
    async def scenario():
        async with delivery_case() as (redis, request_id, task):
            assert await enqueue_request(redis, task, request_id)
            key = delivery_key(task.name, request_id)
            old = await redis.get(key)
            await redis.pexpire(key, 1)
            await asyncio.sleep(.02)
            assert await enqueue_request(redis, task, request_id)
            current = await redis.get(key)
            assert current != old
            assert await redis.eval(UPDATE_DELIVERY, 1, key, old, "315") == 0
            assert await redis.eval(UPDATE_DELIVERY, 1, key, old, "0") == 0
            assert await redis.get(key) == current
            assert await redis.eval(UPDATE_DELIVERY, 1, key, current, "315") == 1
            assert 310 <= await redis.ttl(key) <= 315
            assert await redis.eval(UPDATE_DELIVERY, 1, key, current, "0") == 1
            assert not await redis.exists(key)
    asyncio.run(scenario())


def test_cve_and_dd_tasks_have_independent_delivery_markers(delivery_case):
    async def scenario():
        async with delivery_case() as (redis, request_id, cve):
            dd = SimpleNamespace(name="service.tasks.check_defectdojo", apply_async=MagicMock())
            assert await enqueue_request(redis, cve, request_id)
            assert await enqueue_request(redis, dd, request_id)
            assert cve.apply_async.call_count == dd.apply_async.call_count == 1
    asyncio.run(scenario())
