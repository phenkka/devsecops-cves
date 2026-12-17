import json
import os
from pathlib import Path
import shutil
import subprocess
from types import SimpleNamespace
from uuid import uuid4
from unittest.mock import Mock
import pytest
from fastapi.testclient import TestClient
from main import app
from service.tasks import process_cves


@pytest.fixture(autouse=True)
def isolated_webhook_configuration(monkeypatch):
    monkeypatch.delenv("MATTERMOST_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("MATTERMOST_CHANNEL", raising=False)


@pytest.fixture
def publish(monkeypatch):
    publish = Mock()
    monkeypatch.setattr(process_cves, "apply_async", publish)
    return publish


@pytest.fixture
def client():
    with TestClient(app) as client:
        yield client


@pytest.fixture
def mock_stack(tmp_path):
    if os.getenv("CVE_TEST_DOCKER") != "1":
        pytest.skip("Set CVE_TEST_DOCKER=1 to run the isolated Docker integration test")
    if not shutil.which("docker"):
        pytest.fail("Docker with Compose is required")
    root = Path(__file__).resolve().parents[1]
    project = "cve-celery-test-" + uuid4().hex[:12]
    profiles = ["--profile", "mock", "--profile", "dojo-mock", "--profile", "mattermost-mock"]
    result = subprocess.run(
        ["docker", "compose", "--project-directory", str(root), "--env-file", str(root / ".env.example"),
         *profiles, "config", "--format", "json"],
        capture_output=True, text=True, check=True, timeout=30,
    )
    config = json.loads(result.stdout)
    config["name"] = project
    config["networks"] = {"default": {}}
    config["volumes"]["redis-data"] = {"name": project + "_redis-data"}
    ports = {"cve-service": 8000, "mock-codescoring": 8081, "mock-defectdojo": 8083, "mock-mattermost": 8085}
    for name, service in config["services"].items():
        service.pop("profiles", None)
        service["restart"] = "no"
        if name in ports:
            service["ports"] = [{"target": ports[name], "published": "0", "host_ip": "127.0.0.1", "protocol": "tcp"}]
        if "healthcheck" in service:
            service["healthcheck"].update(interval="1s", start_period="1s", retries=30)
    for name in ("cve-service", "worker"):
        config["services"][name]["environment"].update(REDIS_URL="redis://redis:6379/0")
    config["services"]["worker"]["environment"].update(
        CODESCORING_URL="http://mock-codescoring:8081", CODESCORING_TOKEN="test-token",
        CODESCORING_POLICY_ID="1", CODESCORING_CVE_LIST_PATH="/children/0/value/items",
        CVE_RECORD_URL="http://mock-codescoring:8081", GITHUB_ADVISORY_URL="http://mock-codescoring:8081",
        GITHUB_TOKEN="", OSV_URL="http://mock-codescoring:8081",
        DEFECTDOJO_ENABLED="true", DEFECTDOJO_URL="http://mock-defectdojo:8083", DEFECTDOJO_TOKEN="dojo-test-token",
        MATTERMOST_WEBHOOK_URL="http://mock-mattermost:8085/hooks/test-hook", MATTERMOST_CHANNEL="cve-alerts",
        CELERY_RETRY_INTERVAL="1", DEFECTDOJO_RETRY_INTERVAL="1", MATTERMOST_RETRY_INTERVAL="1",
    )
    filename = tmp_path / "compose.json"
    filename.write_text(json.dumps(config))
    command = ["docker", "compose", "--project-directory", str(root), "-p", project, "-f", str(filename)]

    def compose(*args):
        result = subprocess.run([*command, *args], capture_output=True, text=True, timeout=240)
        if result.returncode:
            pytest.fail(f"Compose {args} failed:\n{result.stdout}\n{result.stderr}")
        return result.stdout.strip()

    try:
        compose("up", "--build", "-d", "--wait", "--wait-timeout", "90")
        yield SimpleNamespace(compose=compose, urls={name: "http://" + compose("port", name, str(port))
                                                     for name, port in ports.items()})
    except Exception:
        print(compose("logs", "--no-color", "--tail", "50"))
        raise
    finally:
        compose("down", "--volumes", "--remove-orphans", "--rmi", "local", "--timeout", "3")
