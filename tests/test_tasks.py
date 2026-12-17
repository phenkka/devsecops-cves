import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import ANY, AsyncMock, MagicMock
import pytest
from celery import Task
from celery.exceptions import Retry
from kombu.exceptions import OperationalError
from service import tasks
from service.celery_app import app


REQUEST_ID = "550e8400-e29b-41d4-a716-446655440000"
KEY = "cve:request:" + REQUEST_ID


@pytest.fixture
def redis(monkeypatch):
    client = SimpleNamespace(sismember=AsyncMock(return_value=True), zscore=AsyncMock(return_value=None),
                             aclose=AsyncMock(), exists=AsyncMock(return_value=False),
                             set=AsyncMock(return_value=True), eval=AsyncMock(return_value=1))
    monkeypatch.setattr(tasks, "create_redis_client", lambda: client)
    return client


@pytest.fixture
def clients(monkeypatch):
    @asynccontextmanager
    async def client(*args, **kwargs):
        yield object()
    for name in ("create_codescoring_client", "create_cve_record_client", "create_advisory_clients", "create_defectdojo_client"):
        monkeypatch.setattr(tasks, name, client)
    for name, value in {"CODESCORING_URL": "http://cs.test", "CODESCORING_TOKEN": "fake", "CODESCORING_POLICY_ID": "1",
                        "CODESCORING_CVE_LIST_PATH": "/items", "CVE_RECORD_URL": "http://cna.test"}.items():
        monkeypatch.setenv(name, value)
    return client


def test_api_publication_contains_only_request_id(monkeypatch, redis):
    send = MagicMock()
    monkeypatch.setattr(tasks.process_cves, "apply_async", send)
    asyncio.run(tasks.publish_cve_request(REQUEST_ID, redis))
    send.assert_called_once_with(args=[REQUEST_ID], task_id=ANY, retry=False)


def test_publication_outage_keeps_saved_request_for_beat(client, redis_client, monkeypatch, caplog):
    import service.routes.receive as route
    monkeypatch.setattr(route, "publish_cve_request", tasks.publish_cve_request)
    send = MagicMock(side_effect=OperationalError("synthetic broker outage"))
    monkeypatch.setattr(tasks.process_cves, "apply_async", send)
    response = client.post("/cves", json={"cves": ["CVE-2021-44228"]})
    assert response.status_code == 200 and response.json()["message"] == "accepted"
    redis_client.pipeline.return_value.execute.assert_awaited_once()
    assert redis_client.pipeline.return_value.sadd.call_args.args[0] == "cve:pending"
    assert response.json()["request_id"] in caplog.text and "Beat will recover" in caplog.text


def test_completed_task_does_not_repeat_http_work(redis, monkeypatch):
    redis.sismember.return_value = False
    client = MagicMock()
    monkeypatch.setattr(tasks, "create_codescoring_client", client)
    assert asyncio.run(tasks.run_cve_request(REQUEST_ID))
    client.assert_not_called()
    redis.aclose.assert_awaited_once()


def test_completed_pipeline_sends_dd_task_without_reusing_http_clients(redis, clients, monkeypatch):
    process = AsyncMock(return_value=True)
    monkeypatch.setattr(tasks, "process_request", process)
    redis.zscore.return_value = 0
    send = MagicMock()
    monkeypatch.setattr(tasks.check_defectdojo, "apply_async", send)
    assert asyncio.run(tasks.run_cve_request(REQUEST_ID))
    assert process.await_args.args[2] == KEY
    send.assert_called_once_with(args=[REQUEST_ID], task_id=ANY, retry=False)
    redis.aclose.assert_awaited_once()


def test_failed_dd_publication_does_not_repeat_base_pipeline(redis, clients, monkeypatch, caplog):
    monkeypatch.setattr(tasks, "process_request", AsyncMock(return_value=True))
    redis.zscore.return_value = 0
    monkeypatch.setattr(tasks.check_defectdojo, "apply_async", MagicMock(side_effect=OperationalError("outage")))
    assert asyncio.run(tasks.run_cve_request(REQUEST_ID))
    assert "DefectDojo publication retained for Beat" in caplog.text
    redis.aclose.assert_awaited_once()


def test_celery_retries_busy_or_incomplete_request(monkeypatch):
    monkeypatch.setattr(tasks, "run_cve_request", AsyncMock(return_value=False))
    retry = MagicMock(side_effect=Retry("scheduled"))
    monkeypatch.setattr(tasks.process_cves, "retry", retry)
    with pytest.raises(Retry):
        tasks.process_cves.run(REQUEST_ID)
    assert isinstance(retry.call_args.kwargs["exc"], tasks.IncompleteRequest)
    assert 0 <= retry.call_args.kwargs["countdown"] <= 5


def test_sequential_celery_calls_use_separate_closed_event_loops(monkeypatch):
    loops = []
    async def process(request_id):
        loops.append(asyncio.get_running_loop())
        return True
    monkeypatch.setattr(tasks, "run_cve_request", process)
    tasks.process_cves.run(REQUEST_ID)
    tasks.process_cves.run(REQUEST_ID)
    assert len(loops) == 2 and loops[0] is not loops[1] and all(loop.is_closed() for loop in loops)


def test_dd_terminal_skip_is_acknowledged_without_retry(redis, clients, monkeypatch):
    redis.zscore.side_effect = [0, None]
    enrich = AsyncMock(return_value=False)
    monkeypatch.setattr(tasks, "enrich_request", enrich)
    assert asyncio.run(tasks.run_defectdojo_request(REQUEST_ID)) is None
    enrich.assert_awaited_once()
    redis.aclose.assert_awaited_once()


def test_dd_waits_until_its_scheduled_retry_without_http_request(redis, monkeypatch):
    redis.zscore.return_value = datetime.now(timezone.utc).timestamp() + 60
    client = MagicMock()
    monkeypatch.setattr(tasks, "create_defectdojo_client", client)
    delay = asyncio.run(tasks.run_defectdojo_request(REQUEST_ID))
    assert 58 < delay <= 60
    client.assert_not_called()
    redis.aclose.assert_awaited_once()


def test_dd_retry_retains_its_due_time(redis, clients, monkeypatch):
    redis.zscore.side_effect = [0, datetime.now(timezone.utc).timestamp() + 70]
    monkeypatch.setattr(tasks, "enrich_request", AsyncMock(return_value=False))
    delay = asyncio.run(tasks.run_defectdojo_request(REQUEST_ID))
    assert 68 < delay <= 70


def test_dd_celery_task_uses_requested_delay(monkeypatch):
    monkeypatch.setattr(tasks, "run_defectdojo_request", AsyncMock(return_value=60))
    retry = MagicMock(side_effect=Retry("scheduled"))
    monkeypatch.setattr(tasks.check_defectdojo, "retry", retry)
    with pytest.raises(Retry):
        tasks.check_defectdojo.run(REQUEST_ID)
    retry.assert_called_once_with(countdown=60)


def test_invalid_task_id_never_opens_redis(monkeypatch):
    create = MagicMock()
    monkeypatch.setattr(tasks, "create_redis_client", create)
    with pytest.raises(ValueError):
        asyncio.run(tasks.run_cve_request("bad-id"))
    create.assert_not_called()


def test_dispatch_recovers_unpublished_request_and_due_dd_but_skips_locked(redis, monkeypatch):
    @asynccontextmanager
    async def claim(*args):
        yield SimpleNamespace(ensure_owned=AsyncMock())
    async def pending(*args, **kwargs):
        yield KEY
        yield "cve:request:550e8400-e29b-41d4-a716-446655440001"
    redis.sscan_iter = pending
    redis.exists.side_effect = [False, True, False]
    redis.zrangebyscore = AsyncMock(return_value=[KEY])
    monkeypatch.setattr(tasks, "hold_lease", claim)
    monkeypatch.setattr(tasks, "requeue_due_requests", AsyncMock())
    monkeypatch.setattr(tasks, "defectdojo_enabled", lambda: True)
    cve_send, dd_send = MagicMock(), MagicMock()
    monkeypatch.setattr(tasks.process_cves, "apply_async", cve_send)
    monkeypatch.setattr(tasks.check_defectdojo, "apply_async", dd_send)
    assert asyncio.run(tasks.dispatch_pending_requests()) == 2
    cve_send.assert_called_once_with(args=[REQUEST_ID], task_id=ANY, retry=False)
    dd_send.assert_called_once_with(args=[REQUEST_ID], task_id=ANY, retry=False)
    redis.aclose.assert_awaited_once()


def test_configuration_uses_late_ack_json_and_single_periodic_dispatch():
    assert app.conf.task_acks_late and app.conf.task_reject_on_worker_lost
    assert app.conf.task_ignore_result and app.conf.result_backend is None
    assert app.conf.accept_content == ["json"] and app.conf.worker_prefetch_multiplier == 1
    assert app.conf.broker_transport_options["global_keyprefix"] == "cve:celery:"
    assert list(app.conf.beat_schedule) == ["dispatch-due-requests"]
    assert app.conf.beat_schedule["dispatch-due-requests"]["task"] == tasks.dispatch_due_requests.name


def test_long_dd_delay_is_left_for_beat_instead_of_waiting_in_redis_broker(monkeypatch):
    monkeypatch.setattr(tasks, "run_defectdojo_request", AsyncMock(return_value=7200))
    retry = MagicMock()
    monkeypatch.setattr(tasks.check_defectdojo, "retry", retry)
    tasks.check_defectdojo.run(REQUEST_ID)
    retry.assert_not_called()


def test_delivery_marker_is_refreshed_at_start_and_released_after_completion(monkeypatch):
    maintain = AsyncMock()
    monkeypatch.setattr(tasks, "maintain_delivery", maintain)
    tasks.process_cves.before_start("task-id", [REQUEST_ID], {})
    tasks.process_cves.after_return("SUCCESS", None, "task-id", [REQUEST_ID], {}, None)
    assert [call.args[-1] for call in maintain.await_args_list] == [180, 0]


def test_periodic_dispatch_task_has_no_per_request_delivery_marker(monkeypatch):
    maintain = AsyncMock()
    monkeypatch.setattr(tasks, "maintain_delivery", maintain)
    tasks.dispatch_due_requests.before_start("task-id", [], {})
    tasks.dispatch_due_requests.after_return("SUCCESS", None, "task-id", [], {}, None)
    maintain.assert_not_awaited()


def test_retry_marker_covers_actual_delay_and_allows_timely_recovery(monkeypatch):
    update = MagicMock()
    monkeypatch.setattr(tasks.process_cves, "_delivery", update)
    monkeypatch.setattr(Task, "retry", MagicMock(side_effect=Retry("scheduled")))
    with pytest.raises(Retry):
        tasks.process_cves.retry(countdown=1)
    assert update.call_args.args[-1] == 16
    with pytest.raises(Retry):
        tasks.process_cves.retry(countdown=300)
    assert update.call_args.args[-1] == 315


def test_completed_pipeline_sends_mattermost_task_when_configured(redis, clients, monkeypatch):
    monkeypatch.setenv("MATTERMOST_WEBHOOK_URL", "http://mattermost.test/hooks/test-hook")
    process = AsyncMock(return_value=True)
    monkeypatch.setattr(tasks, "process_request", process)
    redis.zscore.side_effect = [None, 0]
    send = MagicMock()
    monkeypatch.setattr(tasks.notify_mattermost, "apply_async", send)
    assert asyncio.run(tasks.run_cve_request(REQUEST_ID))
    assert process.await_args.args[-1] is True
    send.assert_called_once_with(args=[REQUEST_ID], task_id=ANY, retry=False)


def test_mattermost_task_waits_until_scheduled_time(redis, monkeypatch):
    redis.zscore.return_value = datetime.now(timezone.utc).timestamp() + 60
    client = MagicMock()
    monkeypatch.setattr(tasks, "create_mattermost_client", client)
    delay = asyncio.run(tasks.run_mattermost_request(REQUEST_ID))
    assert 58 < delay <= 60
    client.assert_not_called()
    redis.aclose.assert_awaited_once()


def test_mattermost_task_closes_clients_after_delivery(redis, clients, monkeypatch):
    monkeypatch.setattr(tasks, "create_mattermost_client", clients)
    redis.zscore.side_effect = [0, None]
    send = AsyncMock(return_value=True)
    monkeypatch.setattr(tasks, "send_mattermost", send)
    assert asyncio.run(tasks.run_mattermost_request(REQUEST_ID)) is None
    assert send.await_args.args[2] == KEY
    redis.aclose.assert_awaited_once()


def test_mattermost_celery_task_retries_requested_delay(monkeypatch):
    monkeypatch.setattr(tasks, "run_mattermost_request", AsyncMock(return_value=60))
    retry = MagicMock(side_effect=Retry("scheduled"))
    monkeypatch.setattr(tasks.notify_mattermost, "retry", retry)
    with pytest.raises(Retry):
        tasks.notify_mattermost.run(REQUEST_ID)
    retry.assert_called_once_with(countdown=60)


def test_dispatch_recovers_scheduled_mattermost_notification(redis, monkeypatch):
    @asynccontextmanager
    async def claim(*args):
        yield SimpleNamespace(ensure_owned=AsyncMock())
    pending = MagicMock()
    pending.__aiter__.return_value = []
    redis.sscan_iter = MagicMock(return_value=pending)
    redis.zrangebyscore = AsyncMock(return_value=[KEY])
    monkeypatch.setattr(tasks, "hold_lease", claim)
    monkeypatch.setattr(tasks, "requeue_due_requests", AsyncMock())
    monkeypatch.setattr(tasks, "defectdojo_enabled", lambda: False)
    monkeypatch.setenv("MATTERMOST_WEBHOOK_URL", "http://mattermost.test/hooks/test-hook")
    send = MagicMock()
    monkeypatch.setattr(tasks.notify_mattermost, "apply_async", send)
    assert asyncio.run(tasks.dispatch_pending_requests()) == 1
    send.assert_called_once_with(args=[REQUEST_ID], task_id=ANY, retry=False)
