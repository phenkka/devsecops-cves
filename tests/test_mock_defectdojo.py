from copy import deepcopy
import pytest
from fastapi.testclient import TestClient
from dev.mock_defectdojo import create_mock_app


HEADERS = {"Authorization": "Token dojo-test-token"}


@pytest.mark.parametrize("authorization", [None, "Token wrong", "Bearer dojo-test-token"])
def test_mock_requires_token(authorization):
    with TestClient(create_mock_app()) as client:
        headers = {} if authorization is None else {"Authorization": authorization}
        for path in ["/api/v2/products/", "/api/v2/endpoints/"]:
            assert client.get(path, headers=headers).status_code == 401


def test_mock_filters_products_and_endpoints_and_paginates():
    with TestClient(create_mock_app()) as client:
        page = client.get("/api/v2/products/?name_exact=example/orders-api", headers=HEADERS).json()
        assert page["count"] == 1 and page["results"][0]["id"] == 100
        page = client.get("/api/v2/endpoints/?product=100&limit=1", headers=HEADERS).json()
        assert page["count"] == 2 and len(page["results"]) == 1 and page["next"]
        second = client.get(page["next"], headers=HEADERS).json()
        assert second["next"] is None and second["results"][0]["product"] == 100
        assert client.get("/api/v2/endpoints/?product=999", headers=HEADERS).json()["results"] == []


def test_mock_has_no_card_test_or_context_write_operations():
    with TestClient(create_mock_app()) as client:
        before = deepcopy((client.app.state.products, client.app.state.endpoints))
        assert set(client.get("/openapi.json").json()["paths"]) == {"/api/v2/products/", "/api/v2/endpoints/"}
        for path in ["/api/v2/findings/", "/api/v2/tests/", "/api/v2/test_types/", "/api/v2/products/", "/api/v2/endpoints/"]:
            for method in ["POST", "PATCH", "DELETE"]:
                assert client.request(method, path, headers=HEADERS, json={}).status_code in {404, 405}
        assert before == (client.app.state.products, client.app.state.endpoints)
