"""Opt-in bounded load/failure test against an isolated, entirely local Compose stack."""
import asyncio
from copy import deepcopy
import json
import os
from pathlib import Path
import time
from urllib.parse import urlsplit
from uuid import UUID
import httpx
import pytest


pytestmark = pytest.mark.skipif(os.getenv("CVE_TEST_STRESS") != "1", reason="Set CVE_TEST_STRESS=1 for the isolated stress test")


def percentile(values, percentile):
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int((len(ordered) - 1) * percentile))], 4)


def test_concurrent_requests_and_service_failures(dojo_stack):
    stack = dojo_stack
    assert urlsplit(stack.api).hostname == "127.0.0.1"
    count = int(os.getenv("CVE_STRESS_REQUESTS", "200"))
    assert 10 <= count <= 2000
    data = json.loads(stack.discovery_file.read_text())
    first = data["findings"][0]
    for i in range(count + 50):
        finding = deepcopy(first)
        finding["pk"] = 200000 + i
        finding["vulnerability"]["code"] = f"CVE-2099-{8000000 + i}"
        data["findings"].append(finding)
    stack.discovery_file.write_text(json.dumps(data))
    stack.compose("restart", "mock-codescoring")
    stack.cs = "http://" + stack.compose("port", "mock-codescoring", "8081")
    with httpx.Client(timeout=5, trust_env=False) as http:
        for attempt in range(100):
            try:
                if http.get(stack.cs + "/openapi.json").status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(.1)
        else:
            pytest.fail("Mock did not restart")
    report = {"requests": count, "post_concurrency": 20,
              "worker_concurrency": int(os.getenv("CVE_TEST_WORKER_CONCURRENCY", "1")),
              "beat_interval_seconds": 1, "phases": {}, "peak_queue": 0}
    destination = Path(os.getenv("CVE_STRESS_REPORT", "/tmp/cve-stress-report.json"))
    accepted = {}
    latencies = []
    overall = time.monotonic()

    async def scenario():
        limit = asyncio.Semaphore(20)
        async with httpx.AsyncClient(timeout=20, trust_env=False, limits=httpx.Limits(max_connections=40)) as http:
            async def submit(i):
                cves = [f"CVE-2099-{8000000 + i}"]
                if i % 2:
                    cves += ["CVE-2026-1234567", "CVE-2099-9999999"]
                async with limit:
                    start = time.monotonic()
                    response = await http.post(stack.api + "/cves", json={"cves": cves})
                    latency = time.monotonic() - start
                assert response.status_code == 200, response.text
                body = response.json()
                assert body["message"] == "accepted" and UUID(body["request_id"]).version == 4
                assert body["request_id"] not in accepted
                accepted[body["request_id"]] = {"cves": cves, "submitted": start}
                latencies.append(latency)
                return body["request_id"]

            async def redis(*args):
                return await asyncio.to_thread(stack.compose, "exec", "-T", "redis", "redis-cli", *args)

            async def drain(ids, allow_dd_error=False):
                remaining = set(ids)
                results = {}
                deadline = time.monotonic() + 240
                last_progress = 0
                async def read(request_id):
                    async with limit:
                        response = await http.get(stack.api + "/cves/" + request_id)
                    assert response.status_code == 200
                    return request_id, response.json()
                while remaining and time.monotonic() < deadline:
                    for request_id, result in await asyncio.gather(*(read(request_id) for request_id in remaining)):
                        dd = result.get("defectdojo") or {}
                        finished = result["status"] == "ready" and dd.get("status") in ({"checked", "partial"} if allow_dd_error else {"checked"})
                        if finished:
                            remaining.remove(request_id)
                            result["_latency"] = time.monotonic() - accepted[request_id]["submitted"]
                            results[request_id] = result
                    queue = int(await redis("LLEN", "cve:celery:cves"))
                    report["peak_queue"] = max(report["peak_queue"], queue)
                    assert queue <= count * 10 + 100, f"Unbounded queue growth: {queue}"
                    if time.monotonic() - last_progress >= 5:
                        print(f"stress progress: ready={len(ids)-len(remaining)}/{len(ids)}, queue={queue}", flush=True)
                        last_progress = time.monotonic()
                    if remaining:
                        await asyncio.sleep(.3)
                assert not remaining, f"Requests not completed: {len(remaining)}"
                return results

            async def validate(results):
                for request_id, result in results.items():
                    assert result["request_id"] == request_id and result["cves"] == accepted[request_id]["cves"]
                    assert result["policy_status"] == "updated" and result["last_error"] is None
                    by_cve = {row["cve"]: row for row in result["alert"]["cves"]}
                    unique = by_cve[accepted[request_id]["cves"][0]]
                    assert unique["severity"] == "medium" and unique["matches"][0]["component"]["version"] == "1.9.0"
                    assert unique["matches"][0]["project"]["name"] == "example/orders-api"
                    assert unique["matches"][0]["alert_priority"] == "high"
                    assert unique["matches"][0]["defectdojo"]["check_status"] == "checked"
                    if "CVE-2026-1234567" in by_cve:
                        assert by_cve["CVE-2026-1234567"]["matches"][0]["alert_priority"] == "normal"
                        assert by_cve["CVE-2099-9999999"]["matches"] == []

            headers = {"Authorization": "Token dojo-test-token"}
            original_products = (await http.get(stack.dd + "/api/v2/products/", headers=headers)).json()
            original_endpoints = (await http.get(stack.dd + "/api/v2/endpoints/", headers=headers)).json()
            await asyncio.to_thread(stack.compose, "stop", "worker")
            ids = await asyncio.gather(*(submit(i) for i in range(count)))
            assert len(set(ids)) == count
            report["peak_queue"] = int(await redis("LLEN", "cve:celery:cves"))
            await asyncio.to_thread(stack.compose, "start", "worker")
            results = await drain(ids)
            await validate(results)
            report["phases"]["burst"] = {"accepted": len(ids), "completed": len(results),
                "end_to_end_p50_seconds": percentile([r["_latency"] for r in results.values()], .5),
                "end_to_end_p95_seconds": percentile([r["_latency"] for r in results.values()], .95)}
            await asyncio.to_thread(stack.compose, "stop", "worker")
            queued = await asyncio.gather(*(submit(i) for i in range(count, count+30)))
            await asyncio.to_thread(stack.compose, "start", "worker")
            restarted = await drain(queued)
            await validate(restarted)
            report["phases"]["worker_restart"] = {"accepted": 30, "completed": len(restarted)}
            await asyncio.to_thread(stack.compose, "stop", "mock-defectdojo")
            outage = await asyncio.gather(*(submit(i) for i in range(count+30, count+40)))
            partial = await drain(outage, allow_dd_error=True)
            assert all(r["defectdojo"]["status"] == "partial" for r in partial.values())
            await asyncio.to_thread(stack.compose, "start", "mock-defectdojo")
            stack.dd = "http://" + await asyncio.to_thread(stack.compose, "port", "mock-defectdojo", "8083")
            recovered = await drain(outage)
            await validate(recovered)
            report["phases"]["dd_outage"] = {"accepted": 10, "base_ready_during_outage": len(partial), "dd_recovered": len(recovered)}
            await asyncio.to_thread(stack.compose, "stop", "redis")
            unavailable = await http.post(stack.api + "/cves", json={"cves": ["CVE-2021-44228"]})
            assert unavailable.status_code == 503
            await asyncio.to_thread(stack.compose, "start", "redis")
            for attempt in range(50):
                response = await http.get(stack.api + "/cves/" + ids[0])
                if response.status_code == 200:
                    break
                await asyncio.sleep(.1)
            last = await submit(count+40)
            final = await drain([last])
            await validate(final)
            report["phases"]["redis_outage"] = {"expected_http_status": 503, "completed_after_restart": 1}
            policy = (await http.get(stack.cs + "/api/policies/1/", headers={"Authorization": "Token test-token"})).json()
            items = policy["conditions"]["children"][0]["value"]["items"]
            required = {cve for row in accepted.values() for cve in row["cves"]}
            assert required <= set(items) and len(items) == len(set(items))
            assert not policy["is_active"] and not policy["is_blocks_build"]
            assert (await http.get(stack.dd + "/api/v2/products/", headers=headers)).json() == original_products
            assert (await http.get(stack.dd + "/api/v2/endpoints/", headers=headers)).json() == original_endpoints
            assert await redis("SCARD", "cve:pending") == "0"
            assert await redis("ZCARD", "cve:defectdojo:pending") == "0"
            deadline = time.monotonic() + 40
            while time.monotonic() < deadline:
                queue = int(await redis("LLEN", "cve:celery:cves"))
                report["peak_queue"] = max(report["peak_queue"], queue)
                unacked = int(await redis("HLEN", "cve:celery:unacked"))
                if queue + unacked <= 1:
                    break
                await asyncio.sleep(.5)
            report["final_unacked"] = unacked
            logs = await asyncio.to_thread(stack.compose, "logs", "--no-color", "worker")
            report["cve_task_deliveries"] = sum("Task service.tasks.process_cves[" in line and "received" in line for line in logs.splitlines())
            report["dd_task_deliveries"] = sum("Task service.tasks.check_defectdojo[" in line and "received" in line for line in logs.splitlines())
            assert queue + unacked <= 1, f"Duplicate messages remain: queue={queue}, unacked={unacked}"
            report["policy_cve_count"] = len(items)
            report["required_cves_preserved"] = len(required)
            report["remaining_pending"] = 0
            report["remaining_dd_pending"] = 0
            report["final_queue"] = queue
    try:
        asyncio.run(scenario())
        report["status"] = "passed"
    except BaseException as exc:
        report["status"] = "failed"
        report["error"] = str(exc)[:1000]
        raise
    finally:
        report["total_seconds"] = round(time.monotonic()-overall, 3)
        if latencies:
            report["post_latency_p50_seconds"] = percentile(latencies, .5)
            report["post_latency_p95_seconds"] = percentile(latencies, .95)
            report["post_latency_max_seconds"] = round(max(latencies), 4)
        report["accepted_total"] = len(accepted)
        destination.write_text(json.dumps(report, ensure_ascii=False, indent=2))
        print(json.dumps(report, ensure_ascii=False), flush=True)
