from copy import deepcopy

import pytest
from fastapi.testclient import TestClient

from dev.mock_codescoring import create_mock_app


@pytest.fixture
def client():
    with TestClient(create_mock_app()) as client:
        yield client


@pytest.mark.parametrize("authorization", [None, "Token wrong-token", "Bearer test-token"])
def test_mock_rejects_missing_or_wrong_token(client, authorization):
    headers = {} if authorization is None else {"Authorization": authorization}
    response = client.get("/api/policies/", headers=headers)
    assert response.status_code == 401


def test_mock_accepts_test_token(client):
    response = client.get("/api/policies/?page=1&page_size=1", headers={"Authorization": "Token test-token"})
    assert response.status_code == 200
    assert response.json()["count"] == 1
    assert response.json()["results"][0]["pk"] == 1


def test_mock_saves_and_returns_policy_conditions(client):
    headers = {"Authorization": "Token test-token"}
    before = client.get("/api/policies/1/", headers=headers).json()
    conditions = deepcopy(before["conditions"])
    conditions["children"][0]["value"]["items"].append("CVE-2022-22965")
    response = client.patch("/api/policies/1/", json={"conditions": conditions}, headers=headers)
    assert response.status_code == 200
    assert client.get("/api/policies/1/", headers=headers).json() == {**before, "conditions": conditions}


def test_mock_rejects_non_object_conditions_without_changing_policy(client):
    headers = {"Authorization": "Token test-token"}
    before = client.get("/api/policies/1/", headers=headers).json()
    response = client.patch("/api/policies/1/", json={"conditions": ["invalid"]}, headers=headers)
    assert response.status_code == 422
    assert client.get("/api/policies/1/", headers=headers).json() == before


def test_mock_reports_missing_policy(client):
    assert client.get("/api/policies/999/", headers={"Authorization": "Token test-token"}).status_code == 404


def test_mock_accepts_another_policy_fixture_without_changing_its_structure():
    original = {"pk": 7, "name": "Fixture", "conditions": {"nested": [{"values": []}]}}
    with TestClient(create_mock_app(original)) as client:
        headers = {"Authorization": "Token test-token"}
        assert client.get("/api/policies/7/", headers=headers).json() == original
        conditions = {"nested": [{"values": ["CVE-2024-3094"]}]}
        response = client.patch("/api/policies/7/", json={"conditions": conditions}, headers=headers)
        assert response.status_code == 200
        assert response.json() == {**original, "conditions": conditions}
        assert client.get("/api/policies/1/", headers=headers).status_code == 404
    assert original["conditions"] == {"nested": [{"values": []}]}
