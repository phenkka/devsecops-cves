import time
import httpx


CVE = "CVE-2026-40894"
EMPTY_CVE = "CVE-2099-9999999"


def test_broker_carries_cves_retries_delivery_and_cleans_acknowledged_tasks(mock_stack):
    stack = mock_stack
    api = stack.urls["cve-service"]
    codescoring = stack.urls["mock-codescoring"]

    def until(check):
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            if value := check():
                return value
            time.sleep(.15)
        raise AssertionError(f"Timed out waiting for {check.__name__}")

    def queued_keys():
        keys = stack.compose("exec", "-T", "redis", "redis-cli", "--scan", "--pattern", "cve:broker:v2:*")
        return keys.splitlines()

    with httpx.Client(timeout=5, trust_env=False) as http:
        assert set(http.get(api + "/openapi.json").json()["paths"]) == {"/cves"}
        stack.compose("stop", "worker", "mock-mattermost")
        response = http.post(api + "/cves", json={"cves": [CVE, EMPTY_CVE]})
        response.raise_for_status()
        request_id = response.json()["request_id"]
        assert response.json()["message"] == "accepted"
        assert http.get(api + "/cves/" + request_id).status_code == 404
        assert "cve:broker:v2:cves" in queued_keys()
        stack.compose("start", "worker")

        def updated_policy():
            info = http.get(codescoring + "/api/policies/1/", headers={"Authorization": "Token test-token"}).json()
            cves = info["conditions"]["children"][0]["value"]["items"]
            return {CVE, EMPTY_CVE}.issubset(cves)

        until(updated_policy)
        until(lambda: "Retry in" in stack.compose("logs", "--no-color", "worker"))
        stack.compose("up", "-d", "--wait", "--wait-timeout", "30", "mock-mattermost")
        mattermost = "http://" + stack.compose("port", "mock-mattermost", "8085")

        def delivered():
            messages = http.get(mattermost + "/messages").json()
            return messages if len(messages) == 2 else None

        messages = until(delivered)
        assert all(message["channel"] == "cve-alerts" for message in messages)
        assert CVE in messages[0]["text"] and "example/orders-api" in messages[0]["text"]
        assert "🔴 Высокий приоритет" in messages[0]["text"] and "[Тык](http://mock-defectdojo:8083/asset/100)" in messages[0]["text"]
        assert messages[0]["text"].endswith(
            "📦 ` opentelemetry.api 1.9.0 ` · [Тык](http://mock-codescoring:8081/cabinet/catalog/packages/715)"
            " · (испр. в ` 1.15.3 `)  \n"
            "📁 ` example/orders-api ` · [Тык](http://mock-defectdojo:8083/asset/100)"
        )
        assert "/api/v2/endpoints/" not in messages[0]["text"] and "` main `" not in messages[0]["text"]
        assert EMPTY_CVE in messages[1]["text"]
        assert all("Проверено" not in message["text"] and "Отправлено" not in message["text"] for message in messages)
        duplicate = http.post(api + "/cves", json={"cves": [CVE]})
        duplicate.raise_for_status()
        duplicate_id = duplicate.json()["request_id"]
        until(lambda: f"Request {duplicate_id}: CodeScoring policy confirmed" in stack.compose("logs", "--no-color", "worker"))
        assert http.get(mattermost + "/messages").json() == messages
        until(lambda: not {"cve:broker:v2:cves", "cve:broker:v2:unacked", "cve:broker:v2:unacked_index"}.intersection(queued_keys()))
        assert not any(key.startswith(("cve:request:", "celery-task-meta-")) for key in stack.compose(
            "exec", "-T", "redis", "redis-cli", "--scan",
        ).splitlines())
