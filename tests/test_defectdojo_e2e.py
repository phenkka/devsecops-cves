"""Opt-in real HTTP test; starts and removes its own, entirely local Compose stack."""
import time

import httpx
import pytest



def test_real_http_endpoint_enrichment_preserves_alerts_and_never_writes_to_dd(dojo_stack):
    stack = dojo_stack
    with httpx.Client(timeout=5, trust_env=False) as http:
        def get(base, path, token=None):
            response = http.get(base + path, headers={"Authorization": f"Token {token}"} if token else {})
            response.raise_for_status()
            return response.json()

        def submit(cves):
            response = http.post(stack.api + "/cves", json={"cves": cves})
            assert response.status_code == 200 and response.json()["message"] == "accepted"
            return response.json()["request_id"]

        def wait(request_id, status):
            deadline = time.monotonic() + 40
            result = None
            while time.monotonic() < deadline:
                result = get(stack.api, "/cves/" + request_id)
                if (result.get("defectdojo") or {}).get("status") == status:
                    assert result["status"] == "ready" and result["policy_status"] == "updated"
                    return result
                time.sleep(0.1)
            pytest.fail(f"Endpoint check did not reach {status}: {result}")

        assert set(get(stack.api, "/openapi.json")["paths"]) == {"/cves", "/cves/{request_id}"}
        dd_schema = get(stack.dd, "/openapi.json")
        assert set(dd_schema["paths"]) == {"/api/v2/products/", "/api/v2/endpoints/"}
        assert all(set(operation) == {"get"} for operation in dd_schema["paths"].values())
        before_endpoints = get(stack.dd, "/api/v2/endpoints/", "dojo-test-token")
        before_products = get(stack.dd, "/api/v2/products/", "dojo-test-token")
        cves = ["CVE-2026-40894", "CVE-2026-1234567", "CVE-2026-7654321", "CVE-2099-9999999"]
        before_policy = get(stack.cs, "/api/policies/1/", "test-token")
        stack.compose("stop", "mock-defectdojo")
        request_id = submit(cves)
        failed = wait(request_id, "partial")
        assert len(failed["alert"]["cves"]) == 4
        assert all(match["alert_priority"] == "normal" for row in failed["alert"]["cves"] for match in row["matches"])
        assert failed["defectdojo"]["next_retry_at"]
        assert stack.compose("exec", "-T", "redis", "redis-cli", "ZSCORE", "cve:defectdojo:pending", "cve:request:" + request_id)
        policy = get(stack.cs, "/api/policies/1/", "test-token")
        assert set(cves) <= set(policy["conditions"]["children"][0]["value"]["items"])
        assert all(policy[field] == before_policy[field] for field in ["is_active", "is_blocks_build"])
        stack.compose("stop", "worker")
        stack.compose("up", "-d", "--wait", "mock-defectdojo")
        stack.dd = "http://" + stack.compose("port", "mock-defectdojo", "8083")
        stack.compose("start", "worker")
        result = wait(request_id, "checked")
        assert result["revision"] == failed["revision"] and len(result["alert"]["cves"]) == 4
        by_cve = {row["cve"]: row for row in result["alert"]["cves"]}
        assert by_cve["CVE-2026-40894"]["matches"][0]["alert_priority"] == "high"
        assert by_cve["CVE-2026-1234567"]["matches"][0]["alert_priority"] == "normal"
        assert by_cve["CVE-2099-9999999"]["severity"] is None and by_cve["CVE-2099-9999999"]["matches"] == []
        assert by_cve["CVE-2026-7654321"]["matches"][0]["alert_priority"] == "normal"
        external = by_cve["CVE-2026-7654321"]["matches"][0]
        assert external["external"] is True and external["alert_priority_reasons"] == []
        assert external["defectdojo"]["matching_domains"] == [] and external["deployed_regions"] == ["AE", "SA", "QA"]
        orders = by_cve["CVE-2026-40894"]["matches"][0]
        reports = by_cve["CVE-2026-1234567"]["matches"][0]
        assert orders["defectdojo"]["check_status"] == reports["defectdojo"]["check_status"] == "checked"
        assert orders["external"] is False and orders["alert_priority_reasons"] == ["endpoint_domain"]
        assert orders["deployed_regions"] == ["RU", "BY", "KZ", "AE", "SA", "QA"]
        assert reports["external"] is False and reports["alert_priority_reasons"] == []
        assert {row["host"] for row in orders["defectdojo"]["matching_domains"]} == {"api.goldapple.ru", "plaid-orders.goldapple.kz"}
        assert reports["defectdojo"]["matching_domains"] == [] and reports["component"]["name"] == "requests"
        assert {match["project"]["pk"]: match["defectdojo"]["product_id"] for row in result["alert"]["cves"] for match in row["matches"]} == {1: 100, 2: 200, 3: 300}
        assert orders["defectdojo"]["product_url"] == "http://mock-defectdojo:8083/product/100"
        assert by_cve["CVE-2026-40894"]["severity"] == "medium"
        assert by_cve["CVE-2026-40894"]["severity_source"] == "codescoring"
        assert "projects" not in result["defectdojo"]
        repeated = wait(submit(cves), "checked")
        assert [match["alert_priority"] for row in repeated["alert"]["cves"] for match in row["matches"]] == [match["alert_priority"] for row in result["alert"]["cves"] for match in row["matches"]]
        assert get(stack.dd, "/api/v2/endpoints/", "dojo-test-token") == before_endpoints
        assert get(stack.dd, "/api/v2/products/", "dojo-test-token") == before_products
        assert stack.compose("exec", "-T", "redis", "redis-cli", "ZCARD", "cve:defectdojo:pending") == "0"
        assert http.post(stack.dd + "/api/v2/findings/", headers={"Authorization": "Token dojo-test-token"}, json={}).status_code == 404


def test_beat_recovers_unpublished_request_and_runs_due_recheck(dojo_stack):
    stack = dojo_stack
    program = """
import asyncio
from service.redis_client import create_redis_client
from service.storage import save_cve_request
from service.schemas import CveList
async def main():
    redis = create_redis_client()
    try:
        print(await save_cve_request(redis, CveList(cves=['CVE-2099-9999999'])))
    finally:
        await redis.aclose()
asyncio.run(main())
"""
    # No Celery publication: exercise the durable pending record and the real Beat scheduler.
    request_id = stack.compose("exec", "-T", "cve-service", "python", "-c", program)
    with httpx.Client(timeout=5, trust_env=False) as http:
        def wait(previous_completed=None):
            deadline = time.monotonic() + 40
            while time.monotonic() < deadline:
                result = http.get(stack.api + "/cves/" + request_id).json()
                if (result.get("defectdojo") or {}).get("status") == "checked" and result.get("completed_at") != previous_completed:
                    assert result["status"] == "ready"
                    return result
                time.sleep(.1)
            pytest.fail("Beat did not recover or recheck the saved request")
        first = wait()
        assert first["lookup_status"] == "unconfirmed" and first["next_check_at"]
        before = stack.compose("logs", "--no-color", "mock-codescoring").count('PATCH /api/policies/1/')
        assert before == 1
        stack.compose("exec", "-T", "redis", "redis-cli", "ZADD", "cve:recheck", "0", "cve:request:" + request_id)
        second = wait(first["completed_at"])
        assert second["revision"] == first["revision"] and second["next_check_at"] > first["next_check_at"]
        after = stack.compose("logs", "--no-color", "mock-codescoring").count('PATCH /api/policies/1/')
        assert after == before
        assert stack.compose("exec", "-T", "redis", "redis-cli", "SISMEMBER", "cve:pending", "cve:request:" + request_id) == "0"


def test_celery_redelivers_after_pool_process_is_killed_without_beat(dojo_stack):
    stack = dojo_stack
    stack.compose("stop", "beat")
    deadline = time.monotonic() + 15
    while int(stack.compose("exec", "-T", "redis", "redis-cli", "HLEN", "cve:celery:unacked")):
        assert time.monotonic() < deadline, "Worker did not become idle"
        time.sleep(.1)
    pause = "import os,signal; pids=open('/proc/1/task/1/children').read().split(); assert len(pids)==1,pids; os.kill(int(pids[0]),signal.SIGSTOP); print(pids[0])"
    child = stack.compose("exec", "-T", "worker", "python", "-c", pause)
    with httpx.Client(timeout=5, trust_env=False) as http:
        response = http.post(stack.api + "/cves", json={"cves": ["CVE-2026-40894"]})
        assert response.status_code == 200
        request_id = response.json()["request_id"]
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if int(stack.compose("exec", "-T", "redis", "redis-cli", "HLEN", "cve:celery:unacked")) > 0:
                break
            time.sleep(.1)
        else:
            pytest.fail("Celery did not reserve the request")
        stack.compose("exec", "-T", "worker", "python", "-c", "import os,signal; os.kill(" + child + ",signal.SIGKILL)")
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            result = http.get(stack.api + "/cves/" + request_id).json()
            if (result.get("defectdojo") or {}).get("status") == "checked":
                assert result["status"] == "ready" and result["policy_status"] == "updated"
                assert result["alert"]["cves"][0]["matches"][0]["alert_priority"] == "high"
                break
            time.sleep(.1)
        else:
            pytest.fail("Celery did not redeliver the request after losing its pool process")
        replacement = stack.compose("exec", "-T", "worker", "python", "-c", "print(open('/proc/1/task/1/children').read().strip())")
        assert child not in replacement.split() and replacement
