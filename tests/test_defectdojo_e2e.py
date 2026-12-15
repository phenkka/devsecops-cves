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
    # Add a synthetic third affected project to exercise EXTERNAL without a matching domain.
    discovery = json.loads((root / "dev" / "discovery.json").read_text())
    finding = json.loads(json.dumps(discovery["findings"][0]))
    finding["pk"] = 99999
    finding["project"] = {"pk": 3, "name": "example/external-api", "version_pk": 303, "version_name": "main"}
    finding["vulnerability"]["code"] = "CVE-2026-7654321"
    discovery["findings"].append(finding)
    fixture = tmp_path / "discovery.json"
    fixture.write_text(json.dumps(discovery))
    for mount in config["services"]["mock-codescoring"]["volumes"]:
        if mount["target"] == "/app/discovery.json":
            mount["source"] = str(fixture)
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
        "DEFECTDOJO_PRIORITY_DOMAINS": "goldapple.ru,goldapple.by,goldapple.kz,goldapple.ae,goldapple.sa,goldapple.qa",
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
        assert by_cve["CVE-2026-7654321"]["matches"][0]["alert_priority"] == "high"
        external = by_cve["CVE-2026-7654321"]["matches"][0]
        assert external["external"] is True and external["alert_priority_reasons"] == ["external"]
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
