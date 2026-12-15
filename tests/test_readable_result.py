from copy import deepcopy
from urllib.parse import parse_qs, urlsplit
import pytest
from service.schemas import RequestResult
from service.funcs.prepare_alert import format_request_result, prepare_alert
from service.funcs.utils.severity import (
    advisory_severity, cna_severity, codescoring_severity, normalize_severity,
)


REQUEST_ID = "550e8400-e29b-41d4-a716-446655440000"
CVE = "CVE-2026-40894"


def stored_result():
    finding = {
        "project": {"pk": 135, "name": "example/checkout", "version_pk": 1161, "version_name": "main"},
        "dependency": {"pk": 715, "name": "opentelemetry.api", "version": "1.9.0"},
        "files": [{"path": "src/bom.json"}],
    }
    discovery = {CVE: {"codescoring": {"status": "found", "severity": "medium"},
                       "cve_cna": {"status": "not_found"}, "matches": [finding]}}
    return RequestResult(
        request_id=REQUEST_ID, cves=[CVE], status="ready", created_at="2026-12-15T10:00:00Z", revision=1,
        alert=prepare_alert(REQUEST_ID, [CVE], discovery, 3),
        defectdojo={"status": "checked", "revision": 1, "base_url": "https://dojo.example.test",
            "projects": [{"project_id": 135, "project_name": "example/checkout", "product_id": 48,
                "status": "checked", "priority": "high", "priority_reasons": ["external", "endpoint_domain"],
                "external": True, "deployed_regions": ["RU"], "metadata_status": "checked", "endpoints_status": "checked",
                "endpoint_count": 300,
                "priority_endpoints": [
                    {"id": i, "host": "API.goldapple.ru." if i % 2 else "api.goldapple.ru", "path": f"/route/{i}",
                     "matched_domain": "goldapple.ru"} for i in range(1, 292)
                ]}]},
    )


def test_cve_severity_is_independent_of_project_priority_and_routes_are_grouped():
    stored = stored_result()
    before = stored.model_dump_json()
    public = format_request_result(stored).model_dump(mode="json")
    cve = public["alert"]["cves"][0]
    match = cve["matches"][0]
    assert cve["severity"] == "medium" and cve["severity_source"] == "codescoring"
    assert "priority" not in cve and "description" not in cve
    assert list(match)[:2] == ["project", "component"]
    assert match["alert_priority"] == "high" and match["alert_priority_reasons"] == ["external", "endpoint_domain"]
    assert match["locations"][0]["files"][0]["path"] == "src/bom.json"
    dojo = match["defectdojo"]
    assert dojo["product_id"] == 48 and dojo["product_url"] == "https://dojo.example.test/product/48"
    assert dojo["total_endpoint_count"] == 300 and dojo["matching_endpoint_count"] == 291
    assert len(dojo["matching_domains"]) == 1
    domain = dojo["matching_domains"][0]
    assert domain["host"] == "api.goldapple.ru" and domain["endpoint_count"] == 291
    url = urlsplit(domain["endpoints_url"])
    assert url.netloc == "dojo.example.test" and url.path == "/api/v2/endpoints/"
    assert parse_qs(url.query) == {"product": ["48"], "host": ["api.goldapple.ru"]}
    assert "priority_endpoints" not in match and "priority_stale" not in match and "priority_check" not in match
    assert "projects" not in public["defectdojo"] and public["defectdojo"]["checked_project_count"] == 1
    assert len(str(public)) < len(before) / 3
    assert stored.model_dump_json() == before


def test_old_results_remain_readable_without_inventing_severity_or_origin(monkeypatch):
    monkeypatch.delenv("DEFECTDOJO_URL", raising=False)
    stored = stored_result().model_dump(mode="json")
    old_cve = stored["alert"]["cves"][0]
    old_cve.pop("severity")
    old_cve.pop("severity_source")
    stored["defectdojo"].pop("base_url")
    cve = format_request_result(RequestResult.model_validate(stored)).alert.cves[0]
    assert cve.severity is None and cve.severity_source is None
    assert cve.matches[0].alert_priority == "high"
    assert cve.matches[0].defectdojo.product_id == 48
    assert cve.matches[0].defectdojo.product_url is None
    assert cve.matches[0].defectdojo.matching_domains[0].endpoints_url is None


@pytest.mark.parametrize("origin,expected", [
    ("https://dojo.example.test", "https://dojo.example.test/product/48"),
    ("https://user:secret@dojo.example.test", None),
    ("https://dojo.example.test/?token=secret", None),
    ("https://dojo.example.test/path", None),
    ("javascript:alert(1)", None),
])
def test_old_records_use_only_valid_origin_from_api_environment(monkeypatch, origin, expected):
    monkeypatch.setenv("DEFECTDOJO_URL", origin)
    stored = stored_result()
    stored.defectdojo.base_url = None
    public = format_request_result(stored)
    assert public.alert.cves[0].matches[0].defectdojo.product_url == expected
    assert "secret" not in public.model_dump_json()


def test_domain_count_deduplicates_endpoint_ids():
    stored = stored_result()
    endpoints = stored.defectdojo.projects[0].priority_endpoints
    endpoints.append(deepcopy(endpoints[0]))
    public = format_request_result(stored).alert.cves[0].matches[0].defectdojo
    assert public.matching_endpoint_count == 291 and public.matching_domains[0].endpoint_count == 291


def test_project_error_keeps_positive_signal_and_exposes_reason_and_previous_data():
    stored = stored_result()
    project = stored.defectdojo.projects[0]
    project.status = "error"
    project.error = "DefectDojo HTTP 503"
    project.stale = project.endpoints_stale = True
    stored.defectdojo.status = "partial"
    public = format_request_result(stored)
    match = public.alert.cves[0].matches[0]
    assert match.alert_priority == "high" and match.defectdojo.check_status == "error"
    assert match.defectdojo.error == "DefectDojo HTTP 503" and match.defectdojo.using_previous_result
    assert match.defectdojo.endpoints_using_previous_result
    assert public.defectdojo.error_project_count == 1


def test_pending_summary_counts_projects_even_before_first_dd_request():
    stored = stored_result()
    stored.defectdojo.projects = []
    stored.defectdojo.status = "pending"
    public = format_request_result(stored)
    assert public.defectdojo.project_count == public.defectdojo.pending_project_count == 1
    assert public.alert.cves[0].matches[0].defectdojo.check_status == "pending"


@pytest.mark.parametrize("value,expected", [("MODERATE", "medium"), ("CRITICAL", "critical"),
                                          ("NONE", None), ("UNKNOWN", None), (None, None)])
def test_unknown_severity_is_not_promoted_to_info(value, expected):
    assert normalize_severity(value) == expected


def test_severity_selection_uses_source_precedence_and_prefers_fresh_observations():
    result = {"codescoring": {"status": "found", "severity": "medium"},
              "cve_cna": {"status": "unresolved", "severity": "critical"}, "matches": []}
    alert = prepare_alert(REQUEST_ID, [CVE], {CVE: result}, 3).cves[0]
    assert alert.severity == "medium" and alert.severity_source == "codescoring"
    result["codescoring"].update(status="error", stale=True)
    alert = prepare_alert(REQUEST_ID, [CVE], {CVE: result}, 3).cves[0]
    assert alert.severity == "critical" and alert.severity_source == "cve_cna" and alert.matches == []


def test_sources_extract_explicit_cvss_labels_without_parsing_description_or_vector():
    assert codescoring_severity({"cvss4_severity": {"pk": "HIGH"}, "cvss3_severity": {"pk": "LOW"}}) == "high"
    assert codescoring_severity({"cvss3_severity": {"pk": "NONE"}}) is None
    assert cna_severity({"containers": {"cna": {"metrics": [{"cvssV3_1": {"baseSeverity": "MEDIUM"}}]}}}) == "medium"
    assert advisory_severity({"severity": "moderate"}, "github") == "medium"
    assert advisory_severity({"database_specific": {"severity": "CRITICAL"}}, "osv") == "critical"
    assert advisory_severity({"description": "critical issue"}, "osv") is None


def test_previous_revision_is_counted_as_pending_in_summary():
    stored = stored_result()
    stored.revision = 2
    public = format_request_result(stored)
    assert public.defectdojo.pending_project_count == 1 and public.defectdojo.checked_project_count == 0
    assert public.alert.cves[0].matches[0].defectdojo.check_status == "pending"
    assert public.alert.cves[0].matches[0].defectdojo.using_previous_result


def test_skipped_product_remains_terminal_when_revision_changes():
    stored = stored_result()
    stored.revision = 2
    project = stored.defectdojo.projects[0]
    project.status = "skipped"
    project.error = "Product not found"
    public = format_request_result(stored)
    assert public.defectdojo.skipped_project_count == 1 and public.defectdojo.pending_project_count == 0
    assert public.alert.cves[0].matches[0].defectdojo.check_status == "skipped"
