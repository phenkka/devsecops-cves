import json
from datetime import datetime
from unittest.mock import AsyncMock

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError


REQUEST_ID = "550e8400-e29b-41d4-a716-446655440000"

@pytest.fixture
def record(redis_client):
    fields = {
        "id": REQUEST_ID, "cves": '["CVE-2026-40894"]', "status": "pending",
        "created_at": "2026-12-14T10:00:00+00:00",
        "updated_at": "2026-12-14T10:00:00+00:00", "last_error": "", "failed_stage": "",
    }
    redis_client.hgetall = AsyncMock(return_value=fields)
    return fields


def test_returns_pending_request_without_deleting_it(client, redis_client, record):
    response = client.get(f"/cves/{REQUEST_ID}")
    assert response.status_code == 200
    result = response.json()
    assert result["request_id"] == REQUEST_ID
    assert result["status"] == "pending"
    assert result["cves"] == ["CVE-2026-40894"]
    assert result["alert"] is None
    assert result["last_error"] is None
    redis_client.hgetall.assert_awaited_once_with(f"cve:request:{REQUEST_ID}")
    redis_client.delete.assert_not_called()
    redis_client.pipeline.assert_not_called()


def test_returns_ready_alert_on_repeated_reads(client, redis_client, record):
    alert = {
        "request_id": REQUEST_ID, "policy_id": 3, "policy_status": "updated", "revision": 1,
        "cves": [{"cve": "CVE-2026-40894", "codescoring_status": "not_found",
                  "cve_cna_status": "unresolved", "issues": ["Unknown coordinates"], "matches": [],
                  "lookup_status": "unconfirmed", "sources": {}}],
    }
    record.update(status="ready", alert=json.dumps(alert), completed_at="2026-12-14T10:01:00+00:00")
    first = client.get(f"/cves/{REQUEST_ID}")
    second = client.get(f"/cves/{REQUEST_ID}")
    assert first.status_code == second.status_code == 200
    assert first.json() == second.json()
    assert first.json()["alert"] == alert
    assert datetime.fromisoformat(first.json()["completed_at"]).minute == 1
    redis_client.delete.assert_not_called()
    redis_client.srem.assert_not_called()


def test_reports_retry_stage(client, record):
    record.update(status="enriched", failed_stage="policy", last_error="HTTPStatusError")
    result = client.get(f"/cves/{REQUEST_ID}").json()
    assert result["status"] == "enriched"
    assert result["failed_stage"] == "policy"
    assert result["last_error"] == "HTTPStatusError"
    assert result["alert"] is None


def test_returns_404_for_missing_request(client, redis_client, record):
    redis_client.hgetall.return_value = {}
    response = client.get(f"/cves/{REQUEST_ID}")
    assert response.status_code == 404


def test_returns_422_for_invalid_id_without_reading_redis(client, redis_client, record):
    assert client.get("/cves/invalid").status_code == 422
    redis_client.hgetall.assert_not_awaited()


def test_returns_503_when_redis_unavailable(client, redis_client, record):
    redis_client.hgetall.side_effect = RedisConnectionError("unavailable")
    response = client.get(f"/cves/{REQUEST_ID}")
    assert response.status_code == 503
    assert response.json() == {"detail": "Could not read the request from Redis"}


@pytest.mark.parametrize("changes", [
    {"status": "ready"},
    {"cves": "bad JSON"},
    {"id": "550e8400-e29b-41d4-a716-446655440001"},
    {"status": "unknown"},
    {"alert": "{}"},
])
def test_corrupt_storage_is_not_reported_as_success(client, record, changes):
    record.update(changes)
    response = client.get(f"/cves/{REQUEST_ID}")
    assert response.status_code == 500
    assert response.json() == {"detail": "Stored request data is invalid"}


def test_both_routes_are_documented(client):
    spec = client.get("/openapi.json").json()
    assert "/cves" in spec["paths"]
    assert "/cves/{request_id}" in spec["paths"]
    assert "ready" in spec["components"]["schemas"]["RequestStatus"]["enum"]
