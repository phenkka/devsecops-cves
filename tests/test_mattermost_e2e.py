import time
import httpx
import pytest


@pytest.mark.parametrize("dojo_stack", [True], indirect=True)
def test_complete_alert_is_delivered_after_dd_and_webhook_outages_then_deduplicated(dojo_stack):
    stack = dojo_stack
    with httpx.Client(timeout=5, trust_env=False) as http:
        stack.compose("stop", "mock-defectdojo", "mock-mattermost")
        response = http.post(stack.api + "/cves", json={"cves": ["CVE-2026-40894", "CVE-2099-9999999"]})
        assert response.status_code == 200
        request_id = response.json()["request_id"]
        def wait(status):
            deadline = time.monotonic() + 50
            latest = None
            while time.monotonic() < deadline:
                latest = http.get(stack.api + "/cves/" + request_id).json()
                if (latest.get("mattermost") or {}).get("status") == status:
                    return latest
                time.sleep(.1)
            pytest.fail(f"Mattermost delivery did not reach {status}: {latest}")
        waiting = wait("waiting_data")
        assert waiting["status"] == "ready" and waiting["mattermost"]["attempts"] == 0
        stack.compose("up", "-d", "--wait", "mock-defectdojo")
        failed = wait("error")
        assert failed["defectdojo"]["status"] == "checked" and failed["mattermost"]["next_retry_at"]
        assert "test-hook" not in failed["mattermost"]["last_error"]
        stack.compose("up", "-d", "--wait", "mock-mattermost")
        stack.mm = "http://" + stack.compose("port", "mock-mattermost", "8085")
        sent = wait("sent")
        assert sent["mattermost"]["sent_at"] and sent["mattermost"]["next_retry_at"] is None
        assert sent["mattermost"]["revision"] == sent["revision"]
        messages = http.get(stack.mm + "/messages").json()
        assert len(messages) == 1
        assert messages[0]["channel"] == "cve-alerts"
        text = messages[0]["text"]
        assert all(value in text for value in [
            "CVE-2026-40894", "CVE-2099-9999999", "example/orders-api",
            "opentelemetry.api", "1.9.0", "high", "api.goldapple.ru",
        ])
        key = "cve:request:" + request_id
        stack.compose("exec", "-T", "redis", "redis-cli", "ZADD", "cve:mattermost:pending", "0", key)
        deadline = time.monotonic() + 20
        while stack.compose("exec", "-T", "redis", "redis-cli", "ZSCORE", "cve:mattermost:pending", key):
            assert time.monotonic() < deadline, "Beat did not recover the scheduled notification"
            time.sleep(.1)
        assert http.get(stack.mm + "/messages").json() == messages
