import json
import os
from pathlib import Path
import shutil
import subprocess
from types import SimpleNamespace
from uuid import uuid4
from unittest.mock import AsyncMock, MagicMock
import pytest
from fastapi.testclient import TestClient
from main import app


@pytest.fixture(autouse=True)
def isolated_webhook_configuration(monkeypatch):
    monkeypatch.delenv("MATTERMOST_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("MATTERMOST_CHANNEL", raising=False)


@pytest.fixture
def redis_client(monkeypatch):
    monkeypatch.setattr("service.routes.receive.publish_cve_request", AsyncMock())
    redis = MagicMock()
    redis.ping = AsyncMock(return_value=True)
    redis.set = AsyncMock(return_value=True)
    redis.eval = AsyncMock(return_value=1)
    redis.aclose = AsyncMock()
    pipe = MagicMock()
    pipe.__aenter__ = AsyncMock(return_value=pipe)
    pipe.__aexit__ = AsyncMock(return_value=None)
    pipe.execute = AsyncMock(return_value=[4, 1])
    redis.pipeline.return_value = pipe
    monkeypatch.setattr("service.redis_client.create_redis_client", lambda: redis)
    return redis


@pytest.fixture
def client(redis_client):
    with TestClient(app) as client:
        yield client




@pytest.fixture
def dojo_stack(tmp_path, request):
    if os.getenv("CVE_TEST_DOCKER") != "1":
        pytest.skip("Set CVE_TEST_DOCKER=1 to run the isolated Docker integration test")
    if not shutil.which("docker"):
        pytest.fail("Docker with Compose is required")
    root = Path(__file__).resolve().parents[1]
    project = "cve-dojo-test-" + uuid4().hex[:12]
    with_mattermost = bool(getattr(request, "param", False))
    profiles = ["--profile", "mock", "--profile", "dojo-mock"]
    if with_mattermost:
        profiles.extend(["--profile", "mattermost-mock"])
    result = subprocess.run(
        ["docker", "compose", "--project-directory", str(root), "--env-file", str(root / ".env.example"),
         *profiles, "config", "--format", "json"],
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
        if name in {"cve-service", "mock-codescoring", "mock-defectdojo", "mock-mattermost"}:
            port = {"cve-service": 8000, "mock-codescoring": 8081, "mock-defectdojo": 8083, "mock-mattermost": 8085}[name]
            service["ports"] = [{"target": port, "published": "0", "host_ip": "127.0.0.1", "protocol": "tcp"}]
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
    config["services"]["beat"]["environment"] = {"REDIS_URL": "redis://redis:6379/0", "CELERY_BEAT_INTERVAL": "1"}
    worker = config["services"]["worker"]
    worker["environment"] = {
        "REDIS_URL": "redis://redis:6379/0", "CODESCORING_URL": "http://mock-codescoring:8081",
        "CODESCORING_TOKEN": "test-token", "CODESCORING_POLICY_ID": "1",
        "CODESCORING_CVE_LIST_PATH": "/children/0/value/items", "CELERY_RETRY_INTERVAL": "1",
        "CVE_RECORD_URL": "http://mock-codescoring:8081", "GITHUB_ADVISORY_URL": "http://mock-codescoring:8081",
        "GITHUB_TOKEN": "", "OSV_URL": "http://mock-codescoring:8081", "CVE_RECHECK_INTERVAL": "3600",
        "DEFECTDOJO_ENABLED": "true", "DEFECTDOJO_URL": "http://mock-defectdojo:8083",
        "DEFECTDOJO_TOKEN": "dojo-test-token", "DEFECTDOJO_RETRY_INTERVAL": "1",
        "DEFECTDOJO_PRIORITY_DOMAINS": "goldapple.ru,goldapple.by,goldapple.kz,goldapple.ae,goldapple.sa,goldapple.qa",
    }
    if with_mattermost:
        worker["environment"].update(
            MATTERMOST_WEBHOOK_URL="http://mock-mattermost:8085/hooks/test-hook",
            MATTERMOST_CHANNEL="cve-alerts",
            MATTERMOST_RETRY_INTERVAL="1",
        )
    worker["depends_on"] = {name: {"condition": "service_healthy"}
                            for name in ["redis", "mock-codescoring", "mock-defectdojo"]}
    concurrency = int(os.getenv("CVE_TEST_WORKER_CONCURRENCY", "1"))
    assert 1 <= concurrency <= 8
    worker["command"] = [*worker["command"][:-1], "--concurrency=" + str(concurrency)]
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
        stack = SimpleNamespace(compose=compose, discovery_file=fixture)
        stack.api = "http://" + compose("port", "cve-service", "8000")
        stack.dd = "http://" + compose("port", "mock-defectdojo", "8083")
        stack.cs = "http://" + compose("port", "mock-codescoring", "8081")
        if with_mattermost:
            stack.mm = "http://" + compose("port", "mock-mattermost", "8085")
        yield stack
    except Exception:
        print(compose("logs", "--no-color", "--tail", "50"))
        raise
    finally:
        compose("down", "--volumes", "--remove-orphans", "--rmi", "local", "--timeout", "3")

