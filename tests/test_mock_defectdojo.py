from copy import deepcopy

import pytest
from fastapi.testclient import TestClient
from dev.mock_defectdojo import create_mock_app


HEADERS = {"Authorization": "Token dojo-test-token"}
CREATE = {
    "title": "CVE-2026-40894: component@1.0", "description": "Project and package locations",
    "severity": "Medium", "numerical_severity": "S2", "test": 10000,
    "found_by": [1], "active": True, "verified": False,
    "unique_id_from_tool": "cve-service:example",
    "vulnerability_ids": [{"vulnerability_id": "CVE-2026-40894"}],
}


@pytest.fixture
def client():
    with TestClient(create_mock_app()) as client:
        yield client


@pytest.mark.parametrize("authorization", [None, "Token wrong", "Bearer dojo-test-token"])
def test_mock_requires_token_for_reads_and_writes(client, authorization):
    headers = {} if authorization is None else {"Authorization": authorization}
    for method, path, body in [("GET", "/api/v2/tests/10000/", None),
                               ("GET", "/api/v2/findings/", None),
                               ("POST", "/api/v2/findings/", CREATE),
                               ("PATCH", "/api/v2/findings/1/", {"active": False})]:
        assert client.request(method, path, headers=headers, json=body).status_code == 401
    assert client.app.state.findings == {}


def test_mock_target_chain_and_missing_records(client):
    assert client.get("/api/v2/tests/10000/", headers=HEADERS).json()["engagement"] == 1000
    assert client.get("/api/v2/engagements/1000/", headers=HEADERS).json()["product"] == 100
    assert client.get("/api/v2/products/100/", headers=HEADERS).json()["name"] == "example/orders-api"
    for resource in ["tests", "engagements", "products", "findings"]:
        assert client.get(f"/api/v2/{resource}/999/", headers=HEADERS).status_code == 404


@pytest.mark.parametrize("field,value", [
    ("title", ""), ("title", "x" * 512), ("description", None),
    ("component_name", "x" * 501), ("component_version", "x" * 101),
    ("file_path", "x" * 4001), ("unique_id_from_tool", "x" * 501),
    ("test", True), ("active", "true"), ("found_by", [True]),
    ("found_by", [999]), ("test", 999), ("unexpected_field", "typo"),
    ("vulnerability_ids", ["CVE-2026-40894"]),
    ("vulnerability_ids", [{"vulnerability_id": ""}]),
])
def test_invalid_create_is_rejected_without_writing(client, field, value):
    response = client.post("/api/v2/findings/", headers=HEADERS, json={**CREATE, field: value})
    assert response.status_code == 400
    assert client.app.state.findings == {} and client.app.state.writes == []


@pytest.mark.parametrize("field", ["test", "found_by", "active", "verified", "title", "description", "severity", "numerical_severity"])
def test_create_requires_documented_fields(client, field):
    body = {key: value for key, value in CREATE.items() if key != field}
    assert client.post("/api/v2/findings/", headers=HEADERS, json=body).status_code == 400
    assert client.app.state.findings == {}


@pytest.mark.parametrize("changes", [{"id": 99}, {"test": 20000}, {"active": None},
                                     {"description": None}, {"component_version": "x" * 101},
                                     {"found_by": [999]}, {"typo": True}])
def test_invalid_patch_does_not_change_finding(client, changes):
    before = client.post("/api/v2/findings/", headers=HEADERS, json=CREATE).json()
    assert client.patch(f"/api/v2/findings/{before['id']}/", headers=HEADERS, json=changes).status_code == 400
    assert client.get(f"/api/v2/findings/{before['id']}/", headers=HEADERS).json() == before
    assert len(client.app.state.writes) == 1


def test_patch_keeps_unspecified_fields_and_allows_nullable_coordinates(client):
    before = client.post("/api/v2/findings/", headers=HEADERS, json=CREATE).json()
    changes = {"active": False, "verified": True, "false_p": True, "component_version": None}
    response = client.patch(f"/api/v2/findings/{before['id']}/", headers=HEADERS, json=changes)
    assert response.status_code == 200 and response.json() == {**before, **changes}


def test_search_filters_before_pagination_and_does_not_invent_unique_constraint(client):
    for target, unique_id in [(10000, "same"), (20000, "same"), (10000, "other"), (10000, "same")]:
        response = client.post("/api/v2/findings/", headers=HEADERS,
                               json={**deepcopy(CREATE), "test": target, "unique_id_from_tool": unique_id})
        assert response.status_code == 201
    page = client.get("/api/v2/findings/?test=10000&unique_id_from_tool=same&limit=1", headers=HEADERS).json()
    assert page["count"] == 2 and len(page["results"]) == 1 and page["next"]
    second = client.get(page["next"], headers=HEADERS).json()
    assert second["count"] == 2 and second["next"] is None
    assert second["results"][0]["id"] != page["results"][0]["id"]
    assert client.get("/api/v2/findings/?test=999", headers=HEADERS).json()["results"] == []
