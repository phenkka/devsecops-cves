import json
from datetime import datetime
from unittest.mock import AsyncMock

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError


REQUEST_ID = "550e8400-e29b-41d4-a716-446655440000"

@pytest.fixture
def record(redis_client):
    fields = {
        "id": REQUEST_ID, "cves": '["CVE-2026-40894"]', "status": "pending",
        "created_at": "2026-12-14T10:00:00+00:00",
        "updated_at": "2026-12-14T10:00:00+00:00", "last_error": "", "failed_stage": "",
    }
    redis_client.hgetall = AsyncMock(return_value=fields)
    return fields


def test_returns_pending_request_without_deleting_it(client, redis_client, record):
    response = client.get(f"/cves/{REQUEST_ID}")
    assert response.status_code == 200
    result = response.json()
    assert result["request_id"] == REQUEST_ID
    assert result["status"] == "pending"
    assert result["cves"] == ["CVE-2026-40894"]
    assert result["alert"] is None
    assert result["last_error"] is None
    redis_client.hgetall.assert_awaited_once_with(f"cve:request:{REQUEST_ID}")
    redis_client.delete.assert_not_called()
    redis_client.pipeline.assert_not_called()


def test_returns_ready_alert_on_repeated_reads(client, redis_client, record):
    alert = {
        "request_id": REQUEST_ID, "policy_id": 3, "policy_status": "updated", "revision": 1,
        "cves": [{"cve": "CVE-2026-40894", "codescoring_status": "not_found",
                  "cve_cna_status": "unresolved", "issues": ["Unknown coordinates"], "matches": [],
                  "lookup_status": "unconfirmed", "sources": {}}],
    }
    record.update(status="ready", alert=json.dumps(alert), completed_at="2026-12-14T10:01:00+00:00")
    first = client.get(f"/cves/{REQUEST_ID}")
    second = client.get(f"/cves/{REQUEST_ID}")
    assert first.status_code == second.status_code == 200
    assert first.json() == second.json()
    assert first.json()["alert"] == {
        "policy_id": 3,
        "cves": [{"priority": "normal", "cve": "CVE-2026-40894", "lookup_status": "unconfirmed",
                  "issues": ["Unknown coordinates"], "sources": {}, "matches": []}],
    }
    assert datetime.fromisoformat(first.json()["completed_at"]).minute == 1
    redis_client.delete.assert_not_called()
    redis_client.srem.assert_not_called()


def test_reports_retry_stage(client, record):
    record.update(status="enriched", failed_stage="policy", last_error="HTTPStatusError")
    result = client.get(f"/cves/{REQUEST_ID}").json()
    assert result["status"] == "enriched"
    assert result["failed_stage"] == "policy"
    assert result["last_error"] == "HTTPStatusError"
    assert result["alert"] is None


def test_returns_404_for_missing_request(client, redis_client, record):
    redis_client.hgetall.return_value = {}
    response = client.get(f"/cves/{REQUEST_ID}")
    assert response.status_code == 404


def test_returns_422_for_invalid_id_without_reading_redis(client, redis_client, record):
    assert client.get("/cves/invalid").status_code == 422
    redis_client.hgetall.assert_not_awaited()


def test_returns_503_when_redis_unavailable(client, redis_client, record):
    redis_client.hgetall.side_effect = RedisConnectionError("unavailable")
    response = client.get(f"/cves/{REQUEST_ID}")
    assert response.status_code == 503
    assert response.json() == {"detail": "Could not read the request from Redis"}


@pytest.mark.parametrize("changes", [
    {"status": "ready"},
    {"cves": "bad JSON"},
    {"id": "550e8400-e29b-41d4-a716-446655440001"},
    {"status": "unknown"},
    {"alert": "{}"},
])
def test_corrupt_storage_is_not_reported_as_success(client, record, changes):
    record.update(changes)
    response = client.get(f"/cves/{REQUEST_ID}")
    assert response.status_code == 500
    assert response.json() == {"detail": "Stored request data is invalid"}


def test_both_routes_are_documented(client):
    spec = client.get("/openapi.json").json()
    assert set(spec["paths"]) == {"/cves", "/cves/{request_id}"}
    assert "ready" in spec["components"]["schemas"]["RequestStatus"]["enum"]


def test_ready_output_identifies_each_cve_project_version_package_and_location(client, record):
    from copy import deepcopy
    from pathlib import Path
    from service.funcs.prepare_alert import prepare_alert
    fixture = json.loads((Path(__file__).parents[1] / "dev" / "discovery.json").read_text())
    first = {
        "dependency": {**fixture["packages"][0], "authors": [{"name": "unneeded"}]},
        "project": fixture["findings"][0]["project"],
        "files": [{"path": "src/Orders/Orders.csproj", "url": "https://git.example.test/orders/Orders.csproj"}],
        "relation": {"pk": "indirect", "name": "Indirect"}, "envs": ["runtime"],
        "sources": ["codescoring_cve"],
        "evidence": [{"source": "codescoring_cve", "fixed_version": "1.15.3", "reachable": False}],
    }
    second = deepcopy(first)
    second["project"] = {"pk": 2, "name": "example/reports-api", "version_pk": 202, "version_name": "abc123"}
    second["files"] = [{"path": "bom.json", "url": None}]
    sources = {"codescoring": {"status": "found"}, "cve_cna": {"status": "not_found"}}
    discovery = {
        "CVE-2026-40894": {**sources, "matches": [first, second], "lookup_status": "confirmed"},
        "CVE-2024-3094": {"codescoring": {"status": "not_found"},
                          "cve_cna": {"status": "not_found"}, "matches": []},
    }
    cves = list(discovery)
    alert = prepare_alert(REQUEST_ID, cves, discovery, 3, 2)
    record.update(status="ready", cves=json.dumps(cves), alert=alert.model_dump_json(), revision="2")
    before = record.copy()
    response = client.get(f"/cves/{REQUEST_ID}")
    assert response.status_code == 200
    result = response.json()
    assert result["revision"] == 2
    found, empty = result["alert"]["cves"]
    assert found["cve"] == "CVE-2026-40894"
    assert empty["cve"] == "CVE-2024-3094" and empty["matches"] == []
    match, other_project = found["matches"]
    assert match["project"] == {"pk": 1, "name": "example/orders-api", "version_pk": 101, "version_name": "main"}
    assert match["component"] == {"name": "opentelemetry.api", "version": "1.9.0",
                                   "purl": "pkg:nuget/opentelemetry.api@1.9.0", "technology": "C#"}
    assert match["locations"][0]["files"] == first["files"]
    assert match["locations"][0]["relation"] == "indirect"
    assert match["locations"][0]["environments"] == ["runtime"]
    assert other_project["project"]["version_name"] == "abc123"
    assert other_project["locations"][0]["files"] == second["files"]
    assert match["fixed_versions"] == ["1.15.3"] and match["reachable"] is False
    assert "dependency" not in match and "evidence" not in match
    assert "authors" not in match["component"]
    assert "request_id" not in result["alert"] and "revision" not in result["alert"]
    assert record == before


def test_output_keeps_location_groups_parents_and_applicability_conditions(client, record):
    from service.funcs.prepare_alert import prepare_alert
    finding = {
        "dependency": {"pk": 716, "name": "requests", "version": "2.31.0", "language": {"pk": "Python"}},
        "purl": "pkg:pypi/requests@2.31.0",
        "project": {"pk": 2, "name": "example/reports-api", "version_pk": 102, "version_name": "main"},
        "locations": [
            {"files": [{"path": "backend/requirements.txt"}], "relation": {"pk": "indirect"},
             "environments": ["runtime"], "parents": [{"pk": 1, "name": "parent-client", "version": "1.0"}],
             "requirement": "requests>=2", "match_type": {"pk": "by_resolve"}},
            {"files": [{"path": "tests/requirements.txt"}], "relation": {"pk": "direct"},
             "environments": ["test"], "parents": []},
        ],
        "sources": ["cve_cna_purl"],
        "evidence": [{"source": "cve_cna_purl", "conditions": {"platforms": ["Linux"]}}],
    }
    discovery = {"CVE-2026-40894": {"codescoring": {"status": "not_found"},
                                   "cve_cna": {"status": "partial", "stale": True},
                                   "matches": [finding], "lookup_status": "partial"}}
    alert = prepare_alert(REQUEST_ID, list(discovery), discovery, 3)
    record.update(status="ready", alert=alert.model_dump_json())
    response = client.get(f"/cves/{REQUEST_ID}")
    assert response.status_code == 200
    cve = response.json()["alert"]["cves"][0]
    match = cve["matches"][0]
    assert cve["lookup_status"] == "partial" and cve["sources"]["cve_cna"]["stale"]
    runtime, test = match["locations"]
    assert runtime["files"] == [{"path": "backend/requirements.txt", "url": None}]
    assert runtime["environments"] == ["runtime"] and runtime["relation"] == "indirect"
    assert runtime["parents"] == [{"name": "parent-client", "version": "1.0"}]
    assert runtime["requirement"] == "requests>=2" and runtime["match_type"] == "by_resolve"
    assert test["environments"] == ["test"] and test["relation"] == "direct" and test["parents"] == []
    assert match["fixed_versions"] == [] and match["reachable"] is None
    assert match["applicability_conditions"] == [{"source": "cve_cna_purl", "conditions": {"platforms": ["Linux"]}}]


def test_output_preserves_unknown_purl_and_location_in_old_saved_alert(client, record):
    from service.funcs.prepare_alert import prepare_alert
    finding = {"dependency": {"pk": 1, "name": "requests", "version": "2.31.0"},
               "project": {"pk": 2, "name": "example/reports-api", "version_pk": 102, "version_name": "main"}}
    discovery = {"CVE-2026-40894": {"codescoring": {"status": "found"},
                                   "cve_cna": {"status": "not_found"}, "matches": [finding]}}
    record.update(status="ready", alert=prepare_alert(REQUEST_ID, list(discovery), discovery, 3).model_dump_json())
    response = client.get(f"/cves/{REQUEST_ID}")
    assert response.status_code == 200
    match = response.json()["alert"]["cves"][0]["matches"][0]
    assert match["component"]["purl"] is None and match["component"]["technology"] is None
    assert match["locations"][0]["files"] is None and match["locations"][0]["parents"] is None


def test_malformed_saved_location_is_reported_as_corrupt_data(client, record):
    from service.funcs.prepare_alert import prepare_alert
    finding = {"dependency": {"pk": 1, "name": "requests", "version": "2.31.0"},
               "project": {"pk": 2, "name": "example/reports-api", "version_pk": 102, "version_name": "main"},
               "files": [{"url": None}]}
    discovery = {"CVE-2026-40894": {"codescoring": {"status": "found"},
                                   "cve_cna": {"status": "not_found"}, "matches": [finding]}}
    record.update(status="ready", alert=prepare_alert(REQUEST_ID, list(discovery), discovery, 3).model_dump_json())
    response = client.get(f"/cves/{REQUEST_ID}")
    assert response.status_code == 500
    assert response.json() == {"detail": "Stored request data is invalid"}


def test_removed_inventory_route_returns_404_without_redis_operations(client, redis_client):
    response = client.get("/inventory")
    assert response.status_code == 404
    redis_client.hgetall.assert_not_called()
    redis_client.pipeline.assert_not_called()


def test_result_reports_skipped_dd_project_and_no_next_retry(client, record):
    reason = "Product not found for project 'example/orders-api'"
    record["defectdojo_endpoints"] = json.dumps({
        "status": "partial", "revision": 1, "skipped_projects": {"example/orders-api": reason},
        "projects": [{"project_id": 1, "project_name": "example/orders-api", "status": "skipped", "error": reason}],
        "next_retry_at": None,
    })
    response = client.get(f"/cves/{REQUEST_ID}")
    assert response.status_code == 200
    result = response.json()["defectdojo"]
    assert result["status"] == "partial" and result["next_retry_at"] is None
    assert result["projects"][0]["status"] == "skipped" and result["projects"][0]["error"] == reason


def test_old_card_delivery_data_is_not_exposed_as_endpoint_enrichment(client, record):
    record["defectdojo"] = json.dumps({"status": "synced", "revision": 1, "findings": [{"finding_id": 123}]})
    response = client.get(f"/cves/{REQUEST_ID}")
    assert response.status_code == 200 and response.json()["defectdojo"] is None
