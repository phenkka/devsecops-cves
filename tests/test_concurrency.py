import asyncio
from contextlib import asynccontextmanager
from copy import deepcopy
from datetime import datetime, timezone
import os
from types import SimpleNamespace
from unittest.mock import AsyncMock
from urllib.parse import urlsplit
from uuid import uuid4
import pytest
from redis.asyncio import Redis
from redis.exceptions import LockNotOwnedError
from service.funcs.utils.leases import LeaseLost, RedisLease, hold_lease
from service.funcs.worker import process_request
from service.storage import RequestStore, requeue_due_requests
import service.storage as storage
import service.funcs.worker as worker


@pytest.fixture
def redis_case(monkeypatch):
    url = os.getenv("CVE_TEST_REDIS_URL")
    if not url:
        pytest.skip("Set CVE_TEST_REDIS_URL to an isolated local Redis for concurrency tests")
    if urlsplit(url).hostname not in {"127.0.0.1", "localhost", "::1"}:
        pytest.fail("Concurrency tests require an isolated localhost Redis")
    request_id = str(uuid4())
    key = f"cve:request:{request_id}"
    pending, recheck = f"{key}:pending", f"{key}:recheck"
    policy_id = uuid4().int
    policy_key = f"cve:policy:{policy_id}:lock"
    monkeypatch.setattr(storage, "PENDING_REQUESTS_KEY", pending)
    monkeypatch.setattr(storage, "RECHECK_REQUESTS_KEY", recheck)
    monkeypatch.setattr(worker, "PENDING_REQUESTS_KEY", pending)

    @asynccontextmanager
    async def connect():
        redis = Redis.from_url(url, decode_responses=True, socket_timeout=2, socket_connect_timeout=2)
        try:
            await redis.ping()
            yield SimpleNamespace(redis=redis, key=key, pending=pending, recheck=recheck,
                                  policy_key=policy_key, policy_id=policy_id, request_id=request_id)
        finally:
            keys = [name async for name in redis.scan_iter(match=f"{key}*")]
            await redis.delete(policy_key, *keys)
            await redis.aclose()
    return connect


async def add_request(case, key=None, cve="CVE-2026-40894"):
    import json
    key = key or case.key
    await case.redis.hset(key, mapping={
        "id": case.request_id, "cves": json.dumps([cve]), "status": "pending",
        "created_at": datetime.now(timezone.utc).isoformat(),
    })
    await case.redis.sadd(case.pending, key)


def make_sender(case):
    return SimpleNamespace(
        policy_id=case.policy_id,
        get_policy=AsyncMock(return_value={"conditions": {"items": []}}),
        get_cve_list=lambda conditions: conditions["items"], update_conditions=AsyncMock(),
        find_vulnerable_dependencies=AsyncMock(return_value=[]),
        records=SimpleNamespace(get_record=AsyncMock(return_value=None)),
        advisories=SimpleNamespace(github_advisories=AsyncMock(return_value=[]), osv_records=AsyncMock(return_value=[])),
    )


def test_two_workers_cannot_process_the_same_request(redis_case):
    async def scenario():
        async with redis_case() as case:
            await add_request(case)
            first, second = make_sender(case), make_sender(case)
            entered, finish = asyncio.Event(), asyncio.Event()
            async def lookup(cve):
                entered.set()
                await finish.wait()
                return []
            first.find_vulnerable_dependencies.side_effect = lookup
            task = asyncio.create_task(process_request(case.redis, first, case.key, first.records, first.advisories))
            await asyncio.wait_for(entered.wait(), 2)
            try:
                assert await process_request(case.redis, second, case.key, second.records, second.advisories) is False
                second.get_policy.assert_not_awaited()
                second.find_vulnerable_dependencies.assert_not_awaited()
            finally:
                finish.set()
                assert await task is True
            first.update_conditions.assert_awaited_once()
            assert await case.redis.hget(case.key, "status") == "ready"
            assert not await case.redis.sismember(case.pending, case.key)
    asyncio.run(scenario())


def test_different_requests_share_policy_lock_and_do_not_lose_cves(redis_case):
    async def scenario():
        async with redis_case() as case:
            await add_request(case, cve="CVE-2021-44228")
            other = case.key + ":other"
            await add_request(case, other, "CVE-2024-3094")
            sender = make_sender(case)
            state = {"conditions": {"items": ["CVE-1999-0067"]}}
            entered, finish = asyncio.Event(), asyncio.Event()
            async def read():
                return deepcopy(state)
            async def patch(conditions):
                if not entered.is_set():
                    entered.set()
                    await finish.wait()
                state["conditions"] = deepcopy(conditions)
            sender.get_policy.side_effect = read
            sender.update_conditions.side_effect = patch
            task = asyncio.create_task(process_request(case.redis, sender, case.key, sender.records, sender.advisories))
            await asyncio.wait_for(entered.wait(), 2)
            try:
                assert await process_request(case.redis, sender, other, sender.records, sender.advisories) is False
            finally:
                finish.set()
                assert await task is True
            assert await process_request(case.redis, sender, other, sender.records, sender.advisories) is True
            assert state["conditions"]["items"] == ["CVE-1999-0067", "CVE-2021-44228", "CVE-2024-3094"]
    asyncio.run(scenario())


@pytest.mark.parametrize("lost", ["request", "policy"])
def test_stale_owner_cannot_write_acknowledge_or_complete(redis_case, lost):
    async def scenario():
        async with redis_case() as case:
            await add_request(case)
            await case.redis.zadd(case.recheck, {case.key: 123})
            async with hold_lease(case.redis, case.key + ":lock") as claim:
                async with hold_lease(case.redis, case.policy_key) as policy:
                    store = RequestStore(claim, policy, case.key)
                    await store.ensure_owned()
                    replaced = claim.name if lost == "request" else policy.name
                    await case.redis.set(replaced, "new-owner", px=10000)
                    await case.redis.hset(case.key, mapping={"status": "winner"})
                    with pytest.raises(LeaseLost):
                        await store.update({"status": "loser"})
                    with pytest.raises(LeaseLost):
                        await store.complete({"status": "ready"}, None)
                    with pytest.raises(LeaseLost):
                        await store.acknowledge()
                    assert await case.redis.hget(case.key, "status") == "winner"
                    assert await case.redis.sismember(case.pending, case.key)
                    assert await case.redis.zscore(case.recheck, case.key) == 123
            assert await case.redis.get(replaced) == "new-owner"
    asyncio.run(scenario())


def test_expired_owner_cannot_overwrite_successor_or_release_its_lock(redis_case):
    async def scenario():
        async with redis_case() as case:
            await add_request(case)
            old = RedisLease(case.redis, case.key + ":lock", .05)
            assert await old.lock.acquire(blocking=False, token=old.token)
            async with hold_lease(case.redis, case.policy_key) as policy:
                await asyncio.sleep(.08)
                async with hold_lease(case.redis, old.name, ttl=1) as new:
                    assert new is not None
                    await RequestStore(new, policy, case.key).update({"status": "new-owner"})
                    with pytest.raises(LeaseLost):
                        await RequestStore(old, policy, case.key).update({"status": "old-owner"})
                    with pytest.raises(LockNotOwnedError):
                        await old.lock.release()
                    assert await case.redis.get(new.name) == new.token
                    assert await case.redis.hget(case.key, "status") == "new-owner"
    asyncio.run(scenario())


def test_heartbeat_keeps_lock_during_long_work(redis_case):
    async def scenario():
        async with redis_case() as case:
            async with hold_lease(case.redis, case.key + ":lock", ttl=.3) as lease:
                await asyncio.sleep(.7)
                await lease.ensure_owned()
                async with hold_lease(case.redis, lease.name, ttl=.3) as second:
                    assert second is None
            assert await case.redis.get(case.key + ":lock") is None
    asyncio.run(scenario())


def test_heartbeat_stops_owner_after_ownership_loss(redis_case):
    async def scenario():
        async with redis_case() as case:
            with pytest.raises(LeaseLost):
                async with hold_lease(case.redis, case.key + ":lock", ttl=.15) as lease:
                    await case.redis.set(lease.name, "successor", px=10000)
                    await asyncio.sleep(2)
            assert await case.redis.get(case.key + ":lock") == "successor"
            assert asyncio.current_task().cancelling() == 0
    asyncio.run(scenario())


def test_external_cancellation_is_propagated_and_locks_released(redis_case):
    async def scenario():
        async with redis_case() as case:
            entered = asyncio.Event()
            async def work():
                async with hold_lease(case.redis, case.key + ":lock"):
                    entered.set()
                    await asyncio.sleep(10)
            task = asyncio.create_task(work())
            await asyncio.wait_for(entered.wait(), 2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert await case.redis.get(case.key + ":lock") is None
    asyncio.run(scenario())


def test_two_schedulers_promote_due_request_once(redis_case):
    async def scenario():
        async with redis_case() as case:
            await case.redis.hset(case.key, mapping={"status": "ready", "recheck_done": '["old"]'})
            await case.redis.zadd(case.recheck, {case.key: 0})
            counts = await asyncio.gather(requeue_due_requests(case.redis), requeue_due_requests(case.redis))
            assert sorted(counts) == [0, 1]
            assert await case.redis.hget(case.key, "recheck_done") == "[]"
            assert await case.redis.hget(case.key, "recheck_requested") == "1"
            assert await case.redis.sismember(case.pending, case.key)
            assert await case.redis.zscore(case.recheck, case.key) is None
    asyncio.run(scenario())


def test_scheduler_does_not_reset_checkpoint_of_claimed_or_pending_request(redis_case):
    async def scenario():
        async with redis_case() as case:
            await case.redis.hset(case.key, mapping={"status": "ready", "recheck_done": '["saved"]'})
            await case.redis.zadd(case.recheck, {case.key: 0})
            async with hold_lease(case.redis, case.key + ":lock"):
                assert await requeue_due_requests(case.redis) == 0
                assert await case.redis.hget(case.key, "recheck_done") == '["saved"]'
                assert await case.redis.zscore(case.recheck, case.key) == 0
            await case.redis.sadd(case.pending, case.key)
            assert await requeue_due_requests(case.redis) == 0
            assert await case.redis.hget(case.key, "recheck_done") == '["saved"]'
            await case.redis.srem(case.pending, case.key)
            assert await requeue_due_requests(case.redis) == 1
    asyncio.run(scenario())


def test_deleted_record_is_not_resurrected_by_late_write(redis_case):
    async def scenario():
        async with redis_case() as case:
            await add_request(case)
            async with hold_lease(case.redis, case.key + ":lock") as claim:
                async with hold_lease(case.redis, case.policy_key) as policy:
                    store = RequestStore(claim, policy, case.key)
                    await case.redis.delete(case.key)
                    with pytest.raises(LeaseLost):
                        await store.update({"status": "processing"})
                    with pytest.raises(LeaseLost):
                        await store.complete({"status": "ready"}, None)
                    assert not await case.redis.exists(case.key)
                    await store.acknowledge(missing=True)
                    assert not await case.redis.sismember(case.pending, case.key)
    asyncio.run(scenario())


def test_renewal_redis_error_stops_work_and_leaves_request_for_retry(redis_case):
    from redis.exceptions import ConnectionError as RedisConnectionError
    async def scenario():
        async with redis_case() as case:
            await add_request(case)
            with pytest.raises(LeaseLost):
                async with hold_lease(case.redis, case.key + ":lock", ttl=.15) as lease:
                    lease.lock.reacquire = AsyncMock(side_effect=RedisConnectionError("connection lost"))
                    await asyncio.sleep(2)
            assert await case.redis.sismember(case.pending, case.key)
            assert await case.redis.hget(case.key, "status") == "pending"
            assert asyncio.current_task().cancelling() == 0
    asyncio.run(scenario())


def test_separate_process_cannot_take_live_lock_and_recovers_after_owner_crash(redis_case):
    import sys
    program = """
import asyncio, sys
from redis.asyncio import Redis
from service.funcs.utils.leases import hold_lease
async def main():
    redis = Redis.from_url(sys.argv[1], decode_responses=True)
    try:
        async with hold_lease(redis, sys.argv[2], ttl=.3) as lease:
            print('locked' if lease else 'busy', flush=True)
            if lease and sys.argv[3] == 'wait':
                await asyncio.sleep(20)
    finally:
        await redis.aclose()
asyncio.run(main())
"""
    async def scenario():
        async with redis_case() as case:
            key = case.key + ":lock"
            owner = await asyncio.create_subprocess_exec(
                sys.executable, "-c", program, os.environ["CVE_TEST_REDIS_URL"], key, "wait",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            try:
                assert await asyncio.wait_for(owner.stdout.readline(), 3) == b"locked\n"
                competitor = await asyncio.create_subprocess_exec(
                    sys.executable, "-c", program, os.environ["CVE_TEST_REDIS_URL"], key, "once",
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                )
                output, error = await asyncio.wait_for(competitor.communicate(), 3)
                assert competitor.returncode == 0, error.decode()
                assert output == b"busy\n"
            finally:
                if owner.returncode is None:
                    owner.kill()
                await owner.communicate()
            for _ in range(40):
                if not await case.redis.exists(key):
                    break
                await asyncio.sleep(.025)
            async with hold_lease(case.redis, key) as successor:
                assert successor is not None
    asyncio.run(scenario())
