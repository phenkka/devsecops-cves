import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from service.codescoring import CodeScoringError
from service.storage import (PENDING_REQUESTS_KEY, UPDATE_REQUEST_SCRIPT, COMPLETE_REQUEST_SCRIPT, ACKNOWLEDGE_REQUEST_SCRIPT)
from service.funcs.worker import process_request


def written_fields(redis):
    return [json.loads(call.args[9]) for call in redis.eval.await_args_list
            if call.args[0] in {UPDATE_REQUEST_SCRIPT, COMPLETE_REQUEST_SCRIPT}]


def final_fields(redis):
    return next(json.loads(call.args[9]) for call in reversed(redis.eval.await_args_list)
                if call.args[0] == COMPLETE_REQUEST_SCRIPT)


def fail_completion(redis):
    original = redis.eval.side_effect
    async def evaluate(*args):
        if args[0] == COMPLETE_REQUEST_SCRIPT:
            raise RedisConnectionError("connection lost during completion")
        return await original(*args)
    redis.eval.side_effect = evaluate
    return original


@pytest.fixture
def setup_request():
    redis = MagicMock()
    redis.hgetall = AsyncMock(return_value={
        "id": "550e8400-e29b-41d4-a716-446655440000",
        "created_at": "2026-12-14T10:00:00+00:00",
        "cves": json.dumps(["CVE-2021-44228"]), "status": "pending"
    })
    redis.hset = AsyncMock()
    redis.srem = AsyncMock()
    lock = MagicMock()
    lock.acquire = AsyncMock(return_value=True)
    lock.owned = AsyncMock(return_value=True)
    lock.release = AsyncMock()
    lock.reacquire = AsyncMock(return_value=True)
    claim_lock = MagicMock()
    claim_lock.acquire = AsyncMock(return_value=True)
    claim_lock.owned = AsyncMock(return_value=True)
    claim_lock.reacquire = AsyncMock(return_value=True)
    claim_lock.release = AsyncMock()
    redis.claim_lock = claim_lock
    redis.lock.side_effect = lambda name, **kwargs: lock if ":policy:" in name else claim_lock
    async def evaluate(*args):
        if args[0] in {UPDATE_REQUEST_SCRIPT, COMPLETE_REQUEST_SCRIPT}:
            redis.hgetall.return_value.update(json.loads(args[9]))
        return 1
    redis.eval = AsyncMock(side_effect=evaluate)
    pipe = MagicMock()
    pipe.__aenter__ = AsyncMock(return_value=pipe)
    pipe.__aexit__ = AsyncMock(return_value=None)
    pipe.execute = AsyncMock()
    redis.pipeline.return_value = pipe
    sender = SimpleNamespace(
        policy_id=1, update_conditions=AsyncMock(),
        get_policy=AsyncMock(return_value={"conditions": {"items": []}}),
        get_cve_list=lambda conditions: conditions["items"],
        find_vulnerable_dependencies=AsyncMock(return_value=[]),
        get_dependency=AsyncMock(return_value={
            "pk": 715, "name": "opentelemetry.api", "version": "1.9.0",
            "purl": "pkg:nuget/opentelemetry.api@1.9.0", "language": {"pk": "C#"},
        }),
        records=SimpleNamespace(get_record=AsyncMock(return_value=None)),
        advisories=SimpleNamespace(github_advisories=AsyncMock(return_value=[]),
                                  osv_records=AsyncMock(return_value=[])),
    )
    return redis, sender, lock, pipe


@pytest.mark.parametrize("initial_status", ["pending", "processing"])
def test_retains_discovery_after_confirmed_delivery_and_recovers_processing(setup_request, initial_status):
    redis, sender, lock, pipe = setup_request
    redis.hgetall.return_value["status"] = initial_status
    events = []
    async def confirm(conditions):
        assert conditions == {"items": ["CVE-2021-44228"]}
        events.append("confirmed")
    sender.update_conditions.side_effect = confirm
    original = redis.eval.side_effect
    async def record(*args):
        if args[0] == COMPLETE_REQUEST_SCRIPT:
            events.append("retained")
        return await original(*args)
    redis.eval.side_effect = record
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, setup_request[1].advisories)) is True
    assert events == ["confirmed", "retained"]
    saved = next(fields["discovery"] for fields in written_fields(redis) if "discovery" in fields)
    assert json.loads(saved)["CVE-2021-44228"]["matches"] == []
    final = final_fields(redis)
    assert final["status"] == "ready"
    assert final["completed_at"] == final["updated_at"]
    assert final["last_error"] == final["failed_stage"] == ""
    alert = json.loads(final["alert"])
    assert alert["request_id"] == redis.hgetall.return_value["id"]
    assert alert["policy_status"] == "updated"
    assert alert["cves"][0]["matches"] == []
    pipe.delete.assert_not_called()
    assert any(call.args[0] == COMPLETE_REQUEST_SCRIPT and call.args[4] == "cve:request:test"
               for call in redis.eval.await_args_list)
    assert final_fields(redis)["status"] == "ready"
    lock.release.assert_awaited_once()


@pytest.mark.parametrize("error", [
    CodeScoringError("not confirmed"),
    httpx.ReadTimeout("test timeout"),
    httpx.HTTPStatusError("401", request=httpx.Request("GET", "http://localhost:8081"), response=httpx.Response(401)),
    httpx.HTTPStatusError("503", request=httpx.Request("PATCH", "http://localhost:8081"), response=httpx.Response(503)),
    TimeoutError(),
])
def test_failed_delivery_keeps_enrichment_for_retry(setup_request, error):
    redis, sender, lock, _ = setup_request
    sender.update_conditions.side_effect = error
    assert asyncio.run(process_request(redis, sender, "cve:request:test", setup_request[1].records, setup_request[1].advisories)) is False
    failure = written_fields(redis)[-1]
    assert failure["status"] == "pending"
    assert failure["last_error"] == type(error).__name__
    assert failure["failed_stage"] == "policy"
    redis.pipeline.assert_not_called()
    redis.srem.assert_not_awaited()
    lock.release.assert_awaited_once()


def test_busy_lock_does_not_process_request(setup_request):
    redis, sender, lock, _ = setup_request
    lock.acquire.return_value = False
    assert asyncio.run(process_request(redis, sender, "cve:request:test", setup_request[1].records, setup_request[1].advisories)) is False
    redis.hgetall.assert_not_awaited()
    sender.update_conditions.assert_not_awaited()
    lock.release.assert_not_awaited()


def test_lost_lock_does_not_save_or_send_record(setup_request):
    redis, sender, lock, _ = setup_request
    lock.owned.return_value = False
    assert asyncio.run(process_request(redis, sender, "cve:request:test", setup_request[1].records, setup_request[1].advisories)) is False
    sender.update_conditions.assert_not_awaited()
    redis.pipeline.assert_not_called()


def test_stale_pending_member_is_removed(setup_request):
    redis, sender, lock, _ = setup_request
    redis.hgetall.return_value = {}
    assert asyncio.run(process_request(redis, sender, "cve:request:missing", setup_request[1].records, setup_request[1].advisories)) is False
    redis.eval.assert_awaited_once()
    assert redis.eval.await_args.args[0] == ACKNOWLEDGE_REQUEST_SCRIPT
    assert redis.eval.await_args.args[9] == "missing"
    sender.update_conditions.assert_not_awaited()


def test_completion_failure_keeps_discovery_record(setup_request):
    redis, sender, lock, pipe = setup_request
    fail_completion(redis)
    with pytest.raises(RedisConnectionError):
        asyncio.run(process_request(redis, sender, "cve:request:test", setup_request[1].records, setup_request[1].advisories))
    sender.update_conditions.assert_awaited_once()
    assert any("discovery" in fields for fields in written_fields(redis))
    pipe.delete.assert_not_called()
    lock.release.assert_awaited_once()


def test_worker_uses_common_client_with_nested_policy_fixture(setup_request):
    from dev.mock_codescoring import create_mock_app
    from service.codescoring import CodeScoringClient

    async def scenario():
        redis, _, lock, pipe = setup_request
        app = create_mock_app({"pk": 7, "conditions": {"nested": [{
            "values": ["CVE-2024-3094"], "other": True,
        }]}})
        async with httpx.AsyncClient(
            base_url="https://codescoring.example.org",
            headers={"Authorization": "Token test-token"},
            transport=httpx.ASGITransport(app=app),
        ) as http:
            client = CodeScoringClient(http, 7, "/nested/0/values")
            assert await process_request(redis, client, "cve:request:test", setup_request[1].records, setup_request[1].advisories) is True
        assert app.state.policy["conditions"] == {"nested": [{
            "values": ["CVE-2024-3094", "CVE-2021-44228"], "other": True,
        }]}
        pipe.delete.assert_not_called()
        assert final_fields(redis)["status"] == "ready"
        lock.release.assert_awaited_once()
    asyncio.run(scenario())


def test_worker_keeps_request_when_configured_list_is_missing(setup_request):
    from dev.mock_codescoring import create_mock_app
    from service.codescoring import CodeScoringClient

    async def scenario():
        redis, _, _, _ = setup_request
        app = create_mock_app({"pk": 7, "conditions": {"unchanged": True}})
        async with httpx.AsyncClient(
            base_url="https://codescoring.example.org",
            headers={"Authorization": "Token test-token"},
            transport=httpx.ASGITransport(app=app),
        ) as http:
            client = CodeScoringClient(http, 7, "/absent")
            assert await process_request(redis, client, "cve:request:test", setup_request[1].records, setup_request[1].advisories) is False
        assert app.state.policy["conditions"] == {"unchanged": True}
        redis.pipeline.assert_not_called()
        assert written_fields(redis)[-1]["status"] == "pending"
    asyncio.run(scenario())


def test_worker_delivers_using_observed_codescoring_cve_condition(setup_request):
    from copy import deepcopy
    from dev.mock_codescoring import create_mock_app
    from service.codescoring import CodeScoringClient

    async def scenario():
        redis, _, _, pipe = setup_request
        redis.hgetall.return_value["cves"] = json.dumps(["CVE-2022-22965", "CVE-2021-44228"])
        app = create_mock_app()
        app.state.policy["pk"] = 3
        before = deepcopy(app.state.policy)
        async with httpx.AsyncClient(
            base_url="http://localhost:8081",
            headers={"Authorization": "Token test-token"},
            transport=httpx.ASGITransport(app=app),
        ) as http:
            client = CodeScoringClient(http, 3, "/children/0/value/items")
            assert await process_request(redis, client, "cve:request:test", setup_request[1].records, setup_request[1].advisories) is True
        expected = deepcopy(before)
        expected["conditions"]["children"][0]["value"]["items"].append("CVE-2022-22965")
        assert app.state.policy == expected
        assert app.state.policy["is_active"] is False
        assert app.state.policy["is_blocks_build"] is False
        pipe.delete.assert_not_called()
        assert final_fields(redis)["status"] == "ready"
    asyncio.run(scenario())


def test_policy_retry_uses_persisted_discovery(setup_request):
    redis, sender, _, _ = setup_request
    sender.update_conditions.side_effect = CodeScoringError("retry")
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, setup_request[1].advisories)) is False
    assert redis.hgetall.return_value["status"] == "pending"
    sender.update_conditions.side_effect = None
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, setup_request[1].advisories)) is True
    sender.find_vulnerable_dependencies.assert_awaited_once()
    sender.records.get_record.assert_awaited_once()


def test_failed_lookup_is_reported_and_scheduled_without_blocking_policy(setup_request):
    redis, sender, _, pipe = setup_request
    sender.find_vulnerable_dependencies.side_effect = CodeScoringError("page failed")
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, sender.advisories)) is True
    sender.update_conditions.assert_awaited_once()
    saved = next(fields["discovery"] for fields in written_fields(redis) if "discovery" in fields)
    assert json.loads(saved)["CVE-2021-44228"]["codescoring"]["status"] == "error"
    final = final_fields(redis)
    assert final["status"] == "ready"
    assert final["lookup_status"] == "unconfirmed"
    assert final["next_check_at"]
    assert redis.eval.await_args.args[10]


def test_checkpoint_survives_interruption_on_second_cve(setup_request, monkeypatch):
    import service.funcs.worker as worker
    redis, sender, _, _ = setup_request
    redis.hgetall.return_value["cves"] = json.dumps(["CVE-2021-44228", "CVE-2024-3094"])
    original = worker.discover_cve
    count = 0
    async def interrupted(*args, **kwargs):
        nonlocal count
        count += 1
        if count == 2:
            raise TimeoutError("batch deadline")
        return await original(*args, **kwargs)
    monkeypatch.setattr(worker, "discover_cve", interrupted)
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, sender.advisories)) is False
    assert list(json.loads(redis.hgetall.return_value["discovery"])) == ["CVE-2021-44228"]
    sender.find_vulnerable_dependencies.reset_mock()
    monkeypatch.setattr(worker, "discover_cve", original)
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, sender.advisories)) is True
    sender.find_vulnerable_dependencies.assert_awaited_once_with("CVE-2024-3094")
    sender.update_conditions.assert_awaited_once()


def test_completed_record_is_not_processed_again(setup_request):
    redis, sender, _, pipe = setup_request
    redis.hgetall.return_value["status"] = "ready"
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, setup_request[1].advisories)) is True
    sender.find_vulnerable_dependencies.assert_not_awaited()
    sender.update_conditions.assert_not_awaited()
    assert redis.eval.await_args.args[0] == ACKNOWLEDGE_REQUEST_SCRIPT
    pipe.delete.assert_not_called()

@pytest.mark.parametrize("status", ["policy_updated", "preparing_alert"])
def test_resume_alert_stage_without_lookup_or_policy_write(setup_request, status):
    redis, sender, _, pipe = setup_request
    redis.hgetall.return_value.update(
        status=status, policy_id="7", discovery=json.dumps({"CVE-2021-44228": {
            "codescoring": {"status": "not_found"},
            "cve_cna": {"status": "unresolved", "issues": ["Unknown coordinates"]},
            "matches": [],
        }}),
    )
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, setup_request[1].advisories)) is True
    sender.find_vulnerable_dependencies.assert_not_awaited()
    sender.records.get_record.assert_not_awaited()
    sender.update_conditions.assert_not_awaited()
    alert = json.loads(final_fields(redis)["alert"])
    assert alert["policy_id"] == 7
    assert alert["cves"][0]["issues"] == ["cve_cna: Unknown coordinates"]


def test_failed_alert_preparation_retries_only_alert(setup_request, monkeypatch):
    import service.funcs.worker as worker
    redis, sender, _, pipe = setup_request
    prepare = worker.prepare_alert
    def fail(*args):
        raise ValueError("bad alert data")
    monkeypatch.setattr(worker, "prepare_alert", fail)
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, setup_request[1].advisories)) is False
    assert redis.hgetall.return_value["status"] == "policy_updated"
    assert redis.hgetall.return_value["failed_stage"] == "alert"
    assert redis.hgetall.return_value["last_error"] == "ValueError"
    pipe.execute.assert_not_awaited()
    monkeypatch.setattr(worker, "prepare_alert", prepare)
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, setup_request[1].advisories)) is True
    sender.update_conditions.assert_awaited_once()
    sender.find_vulnerable_dependencies.assert_awaited_once()
    sender.records.get_record.assert_awaited_once()
    assert final_fields(redis)["status"] == "ready"


def test_lost_lock_after_policy_confirmation_does_not_finish_request(setup_request):
    redis, sender, lock, pipe = setup_request
    async def lose_lock(conditions):
        lock.owned.return_value = False
    sender.update_conditions.side_effect = lose_lock
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, setup_request[1].advisories)) is False
    pipe.execute.assert_not_awaited()
    assert all(fields.get("status") != "ready" for fields in written_fields(redis))


def test_completion_failure_resumes_from_policy_checkpoint(setup_request):
    redis, sender, _, pipe = setup_request
    original = fail_completion(redis)
    with pytest.raises(RedisConnectionError):
        asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, setup_request[1].advisories))
    assert redis.hgetall.return_value["status"] == "preparing_alert"
    redis.eval.side_effect = original
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, setup_request[1].advisories)) is True
    sender.update_conditions.assert_awaited_once()
    sender.find_vulnerable_dependencies.assert_awaited_once()

@pytest.mark.parametrize("status", ["enriched", "updating_policy"])
def test_restart_during_policy_stage_reuses_completed_discovery(setup_request, status):
    redis, sender, _, pipe = setup_request
    redis.hgetall.return_value.update(status=status, discovery=json.dumps({"CVE-2021-44228": {
        "codescoring": {"status": "not_found"},
        "cve_cna": {"status": "not_found", "issues": []}, "matches": [],
    }}))
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, setup_request[1].advisories)) is True
    sender.find_vulnerable_dependencies.assert_not_awaited()
    sender.records.get_record.assert_not_awaited()
    sender.update_conditions.assert_awaited_once_with({"items": ["CVE-2021-44228"]})
    assert final_fields(redis)["status"] == "ready"


def test_recheck_updates_unconfirmed_result_without_repeating_policy(setup_request):
    redis,sender,_,pipe=setup_request
    assert asyncio.run(process_request(redis,sender,'cve:request:test',sender.records,sender.advisories,60)) is True
    first=final_fields(redis)
    assert first['lookup_status']=='unconfirmed' and first['revision']=='1'
    assert first['next_check_at']
    redis.hgetall.return_value.update(first)
    redis.hgetall.return_value.update(recheck_requested='1',recheck_done='[]')
    from dev.mock_codescoring import create_mock_app
    finding=create_mock_app().state.discovery['findings'][0]
    sender.find_vulnerable_dependencies.return_value=[finding]
    assert asyncio.run(process_request(redis,sender,'cve:request:test',sender.records,sender.advisories,60)) is True
    final=final_fields(redis)
    assert final['lookup_status']=='confirmed'
    assert final['next_check_at']=='' and final['revision']=='2'
    sender.update_conditions.assert_awaited_once()
    assert redis.eval.await_args.args[10] == ''


def test_unchanged_recheck_keeps_alert_revision(setup_request):
    redis,sender,_,pipe=setup_request
    assert asyncio.run(process_request(redis,sender,'cve:request:test',sender.records,sender.advisories,60)) is True
    first=final_fields(redis)
    redis.hgetall.return_value.update(first,recheck_requested='1',recheck_done='[]')
    assert asyncio.run(process_request(redis,sender,'cve:request:test',sender.records,sender.advisories,60)) is True
    assert final_fields(redis)['revision']=='1'
    sender.update_conditions.assert_awaited_once()


@pytest.mark.parametrize('interval',[0,-1,float('nan'),float('inf'),2592001])
def test_invalid_recheck_interval_rejected(setup_request,interval):
    redis,sender,_,_=setup_request
    with pytest.raises(ValueError):
        asyncio.run(process_request(redis,sender,'cve:request:test',sender.records,sender.advisories,interval))


def test_busy_request_is_not_taken_even_by_worker_for_another_policy(setup_request):
    redis, sender, lock, _ = setup_request
    redis.claim_lock.acquire.return_value = False
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, sender.advisories)) is False
    redis.hgetall.assert_not_awaited()
    sender.update_conditions.assert_not_awaited()
    lock.acquire.assert_not_awaited()


def test_ownership_loss_between_check_and_write_prevents_processing(setup_request):
    redis, sender, _, _ = setup_request
    redis.eval.side_effect = None
    redis.eval.return_value = 0
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, sender.advisories)) is False
    sender.get_policy.assert_not_awaited()
    sender.update_conditions.assert_not_awaited()
    assert len(redis.eval.await_args_list) == 1
    assert not any(fields.get("status") == "ready" for fields in written_fields(redis))


def test_lost_request_lock_during_policy_get_prevents_patch(setup_request):
    redis, sender, _, _ = setup_request
    async def get_policy():
        redis.claim_lock.owned.return_value = False
        return {"conditions": {"items": []}}
    sender.get_policy.side_effect = get_policy
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, sender.advisories)) is False
    sender.update_conditions.assert_not_awaited()
    assert not any(fields.get("policy_status") == "updated" for fields in written_fields(redis))


def test_duplicate_cves_are_processed_once_without_changing_original_request(setup_request):
    redis, sender, _, _ = setup_request
    original_cves = ["CVE-2021-44228", "CVE-2021-44228"]
    redis.hgetall.return_value["cves"] = json.dumps(original_cves)
    assert asyncio.run(process_request(redis, sender, "cve:request:test", sender.records, sender.advisories))
    sender.find_vulnerable_dependencies.assert_awaited_once_with("CVE-2021-44228")
    sender.update_conditions.assert_awaited_once_with({"items": ["CVE-2021-44228"]})
    alert = json.loads(final_fields(redis)["alert"])
    assert [row["cve"] for row in alert["cves"]] == ["CVE-2021-44228"]
    assert json.loads(redis.hgetall.return_value["cves"]) == original_cves
