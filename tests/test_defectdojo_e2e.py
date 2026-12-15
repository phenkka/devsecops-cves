"""Opt-in real HTTP test; starts and removes its own, entirely local Compose stack."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest


@pytest.fixture
def dojo_stack(tmp_path):
    if os.getenv("CVE_TEST_DOCKER") != "1":
        pytest.skip("Set CVE_TEST_DOCKER=1 to run the isolated Docker integration test")
    if not shutil.which("docker"):
        pytest.fail("Docker with Compose is required")
    root = Path(__file__).resolve().parents[1]
    project = "cve-dojo-test-" + uuid4().hex[:12]
    result = subprocess.run(
        ["docker", "compose", "--project-directory", str(root), "--env-file", str(root / ".env.example"),
         "--profile", "mock", "--profile", "dojo-mock", "config", "--format", "json"],
        capture_output=True, text=True, check=True, timeout=30,
    )
    config = json.loads(result.stdout)
    config["name"] = project
    config["networks"] = {"default": {}}
    config.pop("volumes", None)
    for name, service in config["services"].items():
        service.pop("profiles", None)
        service["restart"] = "no"
        service["ports"] = []
        if "healthcheck" in service:
            service["healthcheck"].update(interval="1s", start_period="1s", retries=30)
        if name in {"cve-service", "mock-codescoring", "mock-defectdojo"}:
            port = {"cve-service": 8000, "mock-codescoring": 8081, "mock-defectdojo": 8083}[name]
            service["ports"] = [{"target": port, "published": "0", "host_ip": "127.0.0.1", "protocol": "tcp"}]
    config["services"]["redis"].pop("volumes", None)
    config["services"]["cve-service"]["environment"] = {"REDIS_URL": "redis://redis:6379/0"}
    worker = config["services"]["worker"]
    worker["environment"] = {
        "REDIS_URL": "redis://redis:6379/0", "CODESCORING_URL": "http://mock-codescoring:8081",
        "CODESCORING_TOKEN": "test-token", "CODESCORING_POLICY_ID": "1",
        "CODESCORING_CVE_LIST_PATH": "/children/0/value/items", "WORKER_POLL_INTERVAL": "0.1",
        "CVE_RECORD_URL": "http://mock-codescoring:8081", "GITHUB_ADVISORY_URL": "http://mock-codescoring:8081",
        "GITHUB_TOKEN": "", "OSV_URL": "http://mock-codescoring:8081", "CVE_RECHECK_INTERVAL": "3600",
        "DEFECTDOJO_ENABLED": "true", "DEFECTDOJO_URL": "http://mock-defectdojo:8083",
        "DEFECTDOJO_TOKEN": "dojo-test-token", "DEFECTDOJO_RETRY_INTERVAL": "1",
    }
    worker["depends_on"] = {name: {"condition": "service_healthy"}
                            for name in ["redis", "mock-codescoring", "mock-defectdojo"]}
    filename = tmp_path / "compose.json"
    filename.write_text(json.dumps(config))
    command = ["docker", "compose", "--project-directory", str(root), "--env-file", str(root / ".env.example"),
               "-p", project, "-f", str(filename)]

    def compose(*args):
        result = subprocess.run([*command, *args], capture_output=True, text=True, timeout=240)
        if result.returncode:
            pytest.fail(f"Compose {args} failed:\n{result.stdout}\n{result.stderr}")
        return result.stdout.strip()

    try:
        compose("up", "--build", "-d", "--wait", "--wait-timeout", "90")
        stack = SimpleNamespace(compose=compose)
        stack.api = "http://" + compose("port", "cve-service", "8000")
        stack.dd = "http://" + compose("port", "mock-defectdojo", "8083")
        stack.cs = "http://" + compose("port", "mock-codescoring", "8081")
        yield stack
    except Exception:
        # Only this generated stack contains fake tokens and synthetic package data.
        print(compose("logs", "--no-color", "--tail", "50"))
        raise
    finally:
        compose("down", "--volumes", "--remove-orphans", "--rmi", "local", "--timeout", "3")


def test_real_http_worker_recovers_after_dd_outage_and_restart_without_duplicate_cards(dojo_stack):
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
            pytest.fail(f"Delivery did not reach {status}: {result}")

        def cards():
            return get(stack.dd, "/api/v2/findings/", "dojo-test-token")["results"]

        assert set(get(stack.api, "/openapi.json")["paths"]) == {"/cves", "/cves/{request_id}"}
        assert http.get(stack.dd + "/api/v2/findings/").status_code == 401
        cves = ["CVE-2026-40894", "CVE-2026-1234567"]
        before = get(stack.cs, "/api/policies/1/", "test-token")
        stack.compose("stop", "mock-defectdojo")
        request_id = submit(cves)
        failed = wait(request_id, "partial")
        assert failed["defectdojo"]["next_retry_at"]
        assert stack.compose("exec", "-T", "redis", "redis-cli", "ZSCORE", "cve:defectdojo:pending", "cve:request:" + request_id)
        policy = get(stack.cs, "/api/policies/1/", "test-token")
        assert set(cves) <= set(policy["conditions"]["children"][0]["value"]["items"])
        assert all(policy[field] == before[field] for field in ["is_active", "is_blocks_build"])
        stack.compose("stop", "worker")
        stack.compose("up", "-d", "--wait", "mock-defectdojo")
        stack.dd = "http://" + stack.compose("port", "mock-defectdojo", "8083")
        stack.compose("start", "worker")
        first = wait(request_id, "synced")
        assert first["alert"] == failed["alert"] and first["revision"] == failed["revision"]
        rows = cards()
        assert len(rows) == 2
        by_engagement = {get(stack.dd, f"/api/v2/tests/{row['test']}/", "dojo-test-token")["engagement"]: row for row in rows}
        for project_id, engagement_id, product_id, name in [
            (1, 1000, 100, "opentelemetry.api"), (2, 2000, 200, "requests"),
        ]:
            row = by_engagement[engagement_id]
            test_id = row["test"]
            target_test = get(stack.dd, f"/api/v2/tests/{test_id}/", "dojo-test-token")
            assert target_test["title"] == "CVE Service" and target_test["test_type_name"] == "CVE Service"
            assert target_test["target_start"] == target_test["target_end"]
            assert row["component_name"] == name and row["verified"] is False
            assert row["file_path"] == "/app/bom.json" and "pkg:" in row["description"]
            assert get(stack.dd, f"/api/v2/tests/{test_id}/", "dojo-test-token")["engagement"] == engagement_id
            assert get(stack.dd, f"/api/v2/engagements/{engagement_id}/", "dojo-test-token")["product"] == product_id
            assert any(item["project_id"] == project_id and item["finding_id"] == row["id"]
                       for item in first["defectdojo"]["findings"])
        identifiers = {row["test"]: row["id"] for row in rows}
        changes = {"active": False, "verified": True, "false_p": True, "risk_accepted": True}
        response = http.patch(stack.dd + f"/api/v2/findings/{by_engagement[1000]['id']}/",
                              headers={"Authorization": "Token dojo-test-token"}, json=changes)
        assert response.status_code == 200
        wait(submit(cves), "synced")
        assert {row["test"]: row["id"] for row in cards()} == identifiers
        orders = next(row for row in cards() if row["id"] == by_engagement[1000]["id"])
        assert all(orders[field] == value for field, value in changes.items())
        empty = wait(submit(["CVE-2099-9999999"]), "synced")
        assert empty["defectdojo"]["findings"] == [] and empty["next_check_at"]
        assert len(cards()) == 2
        assert stack.compose("exec", "-T", "redis", "redis-cli", "ZCARD", "cve:defectdojo:pending") == "0"
