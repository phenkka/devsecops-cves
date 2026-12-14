import json
from datetime import datetime, timedelta
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import ResponseError
from redis.exceptions import TimeoutError as RedisTimeoutError

from main import app
from service.storage import PENDING_REQUESTS_KEY


def test_accepts_and_saves_cve_list(client, redis_client):
    payload = {"cves": ["CVE-1999-0067", "CVE-2021-44228", "CVE-2026-1234567"]}
    response = client.post("/cves", json=payload)
    assert response.status_code == 200

    redis_client.pipeline.assert_called_once_with(transaction=True)
    pipe = redis_client.pipeline.return_value
    key = pipe.hset.call_args.args[0]
    fields = pipe.hset.call_args.kwargs["mapping"]
    assert key == f"cve:request:{fields['id']}"
    assert UUID(fields["id"]).version == 4
    assert response.json() == {"message": "accepted", "request_id": fields["id"]}
    assert json.loads(fields["cves"]) == payload["cves"]
    assert fields["status"] == "pending"
    assert fields["updated_at"] == fields["created_at"]
    assert fields["last_error"] == fields["failed_stage"] == ""
    assert datetime.fromisoformat(fields["created_at"]).utcoffset() == timedelta(0)
    pipe.sadd.assert_called_once_with(PENDING_REQUESTS_KEY, key)
    pipe.execute.assert_awaited_once()
    pipe.expire.assert_not_called()


def test_preserves_order_and_duplicates_in_storage(client, redis_client):
    payload = {"cves": ["CVE-2022-22965", "CVE-2021-44228", "CVE-2022-22965"]}
    response = client.post("/cves", json=payload)
    assert response.status_code == 200
    fields = redis_client.pipeline.return_value.hset.call_args.kwargs["mapping"]
    assert response.json() == {"message": "accepted", "request_id": fields["id"]}
    assert json.loads(fields["cves"]) == payload["cves"]


def test_each_request_has_a_separate_record(client, redis_client):
    request_ids = []
    for _ in range(2):
        response = client.post("/cves", json={"cves": ["CVE-2021-44228"]})
        assert response.status_code == 200
        request_ids.append(response.json()["request_id"])
    calls = redis_client.pipeline.return_value.hset.call_args_list
    assert len(calls) == 2
    assert calls[0].args[0] != calls[1].args[0]
    assert request_ids == [call.kwargs["mapping"]["id"] for call in calls]


@pytest.mark.parametrize("payload", [
    {},
    {"cves": []},
    {"cves": None},
    {"cves": "CVE-2021-44228"},
    ["CVE-2021-44228"],
    {"cves": [123]},
    {"cves": ["CVE-2021-44228"], "unexpected": True},
])
def test_rejects_invalid_body_without_writing(client, redis_client, payload):
    response = client.post("/cves", json=payload)
    assert response.status_code == 422
    redis_client.pipeline.assert_not_called()


@pytest.mark.parametrize("invalid_cve", [
    "CVE-2021-123",
    "CVE-21-44228",
    "cve-2021-44228",
    " CVE-2021-44228",
    "CVE-2021-44228 ",
    "CVE-2021-44228\n",
    "CVE-2021-44228-extra",
    "CVE-２０２１-44228",
    "",
])
def test_rejects_entire_batch_without_writing(client, redis_client, invalid_cve):
    response = client.post("/cves", json={"cves": ["CVE-2021-44228", invalid_cve]})
    assert response.status_code == 422
    redis_client.pipeline.assert_not_called()


def test_rejects_malformed_json_without_writing(client, redis_client):
    response = client.post(
        "/cves", content="{broken", headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 422
    redis_client.pipeline.assert_not_called()


@pytest.mark.parametrize("error_type", [RedisConnectionError, RedisTimeoutError, ResponseError])
def test_does_not_acknowledge_when_redis_write_fails(client, redis_client, error_type):
    redis_client.pipeline.return_value.execute.side_effect = error_type("test storage failure")
    response = client.post("/cves", json={"cves": ["CVE-2021-44228"]})
    assert response.status_code == 503
    assert response.json() == {"detail": "Could not save the request to Redis"}


def test_redis_connection_is_closed_on_shutdown(redis_client):
    with TestClient(app):
        redis_client.ping.assert_awaited_once()
    redis_client.aclose.assert_awaited_once()


def test_startup_failure_closes_redis_connection(redis_client):
    redis_client.ping.side_effect = RedisConnectionError("test unavailable at startup")
    with pytest.raises(RedisConnectionError):
        with TestClient(app):
            pass
    redis_client.aclose.assert_awaited_once()
