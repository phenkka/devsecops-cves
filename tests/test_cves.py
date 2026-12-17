from uuid import UUID
import pytest
from kombu.exceptions import OperationalError


def test_queues_ordered_unique_list_and_returns_task_id(client, publish):
    payload = {"cves": ["CVE-1999-0067", "CVE-2021-44228", "CVE-1999-0067"]}
    response = client.post("/cves", json=payload)
    assert response.status_code == 200
    result = response.json()
    assert result["message"] == "accepted" and UUID(result["request_id"]).version == 4
    publish.assert_called_once_with(args=[["CVE-1999-0067", "CVE-2021-44228"]], task_id=result["request_id"])


def test_client_cannot_reuse_or_modify_an_existing_request_id(client, publish):
    payload = {"cves": ["CVE-2021-44228"]}
    request_id = client.post("/cves", json=payload).json()["request_id"]
    assert set(client.get("/openapi.json").json()["paths"]) == {"/cves"}
    for method in ("GET", "PUT", "PATCH", "DELETE"):
        assert client.request(method, f"/cves/{request_id}").status_code == 404
    assert client.post("/cves", json={**payload, "request_id": request_id}).status_code == 422
    publish.assert_called_once_with(args=[payload["cves"]], task_id=request_id)


@pytest.mark.parametrize("payload", [
    {},
    {"cves": []},
    {"cves": None},
    {"cves": "CVE-2021-44228"},
    ["CVE-2021-44228"],
    {"cves": [123]},
    {"cves": ["CVE-2021-44228"], "unexpected": True},
])
def test_rejects_invalid_body_without_publishing(client, publish, payload):
    response = client.post("/cves", json=payload)
    assert response.status_code == 422
    publish.assert_not_called()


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
def test_rejects_entire_batch_without_publishing(client, publish, invalid_cve):
    response = client.post("/cves", json={"cves": ["CVE-2021-44228", invalid_cve]})
    assert response.status_code == 422
    publish.assert_not_called()


def test_rejects_malformed_json_without_publishing(client, publish):
    response = client.post(
        "/cves", content="{broken", headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 422
    publish.assert_not_called()



@pytest.mark.parametrize("error", [OperationalError, OSError])
def test_publication_failure_returns_503(client, publish, error):
    publish.side_effect = error("test queue failure")
    response = client.post("/cves", json={"cves": ["CVE-2021-44228"]})
    assert response.status_code == 503
    assert response.json() == {"detail": "Could not publish the CVE task"}
