import json
from datetime import datetime, timezone
from unittest.mock import AsyncMock, Mock
import httpx
import pytest
from celery.exceptions import Retry
from kombu.exceptions import OperationalError
from pydantic import ValidationError
from service import tasks


CVES = ["CVE-2021-44228", "CVE-2026-40894"]
ID = "550e8400-e29b-41d4-a716-446655440000"


def test_worker_rejects_invalid_cve_before_touching_policy(monkeypatch):
    update = AsyncMock()
    monkeypatch.setattr(tasks, "update_policy", update)
    with pytest.raises(ValidationError):
        tasks.process_cves.run([CVES[0], "invalid-cve"])
    update.assert_not_awaited()


def test_policy_excludes_duplicates_and_publishes_followup_after_confirmation(monkeypatch):
    async def patch(cves, save_existing):
        assert cves == CVES
        await save_existing([CVES[0]])
    publish = Mock()
    monkeypatch.setattr(tasks, "update_policy", patch)
    monkeypatch.setattr(tasks, "mattermost_enabled", lambda: True)
    monkeypatch.setattr(tasks.prepare_notifications, "apply_async", publish)
    tasks.process_cves.push_request(id=ID)
    try:
        tasks.process_cves.run(CVES)
    finally:
        tasks.process_cves.pop_request()
    publish.assert_called_once_with(args=[ID, [CVES[1]]])


def test_lost_patch_response_carries_original_policy_snapshot_in_retry(monkeypatch):
    async def patch(cves, save_existing):
        await save_existing([CVES[0]])
        raise httpx.ReadTimeout("synthetic response loss")
    retry = Mock(side_effect=Retry())
    monkeypatch.setattr(tasks, "update_policy", patch)
    monkeypatch.setattr(tasks.process_cves, "retry", retry)
    with pytest.raises(Retry):
        tasks.process_cves.run(CVES)
    assert retry.call_args.kwargs["args"] == [CVES]
    assert retry.call_args.kwargs["kwargs"] == {"existing": [CVES[0]], "policy_updated": False}


def test_policy_is_not_reapplied_after_followup_publication_failure(monkeypatch):
    patch = AsyncMock()
    async def update(cves, save_existing):
        await patch(cves)
        await save_existing([])
    publish = Mock(side_effect=[OperationalError("queue failure"), None])
    retry = Mock(side_effect=Retry())
    monkeypatch.setattr(tasks, "update_policy", update)
    monkeypatch.setattr(tasks, "mattermost_enabled", lambda: True)
    monkeypatch.setattr(tasks.prepare_notifications, "apply_async", publish)
    monkeypatch.setattr(tasks.process_cves, "retry", retry)
    with pytest.raises(Retry):
        tasks.process_cves.run(CVES)
    args = retry.call_args.kwargs
    assert args["kwargs"]["policy_updated"]
    tasks.process_cves.run(*args["args"], **args["kwargs"])
    patch.assert_awaited_once_with(CVES)
    assert publish.call_count == 2


def test_mattermost_retry_only_includes_messages_without_confirmation(monkeypatch):
    async def send(pending, checked_at):
        assert checked_at.tzinfo == timezone.utc
        assert pending.popleft() == "first"
        raise tasks.MattermostError("synthetic outage")
    retry = Mock(side_effect=Retry())
    monkeypatch.setattr(tasks, "send_mattermost", send)
    monkeypatch.setattr(tasks.notify_mattermost, "retry", retry)
    checked_at = datetime.now(timezone.utc).isoformat()
    with pytest.raises(Retry):
        tasks.notify_mattermost.run(ID, ["first", "second", "third"], checked_at)
    assert retry.call_args.kwargs["args"] == [ID, ["second", "third"], checked_at]


def test_defectdojo_retry_keeps_discovered_matches(monkeypatch):
    result = [{"cve": CVES[1]}]
    discover = AsyncMock(return_value=result)
    render = AsyncMock(side_effect=tasks.DefectDojoError("synthetic time out"))
    retry = Mock(side_effect=Retry())
    monkeypatch.setattr(tasks, "mattermost_enabled", lambda: True)
    monkeypatch.setattr(tasks, "discover_alerts", discover)
    monkeypatch.setattr(tasks, "render_alerts", render)
    monkeypatch.setattr(tasks.prepare_notifications, "retry", retry)
    with pytest.raises(Retry):
        tasks.prepare_notifications.run(ID, [CVES[1]])
    assert json.loads(json.dumps(retry.call_args.kwargs["kwargs"])) == {"discovered": result}
