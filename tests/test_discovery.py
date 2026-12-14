import asyncio
from copy import deepcopy
import json
from pathlib import Path
import httpx
import pytest
from dev.mock_codescoring import create_mock_app
from service.codescoring import CodeScoringClient, CodeScoringError
from service.funcs.utils.advisories import AdvisoryClients
from service.funcs.utils.cve_records import CveRecordClient, CveRecordError
from service.funcs.find_components import discover_cve


@pytest.fixture
def fixture():
    return json.loads((Path(__file__).parents[1] / "dev" / "discovery.json").read_text())


def lookup(fixture, cve, seen=None):
    async def scenario():
        app = create_mock_app(discovery=fixture)
        async def record(request):
            if seen is not None:
                seen.append(request)
        async with (
            httpx.AsyncClient(
                base_url="http://codescoring.test", transport=httpx.ASGITransport(app=app),
                headers={"Authorization": "Token test-token"}, event_hooks={"request": [record]},
            ) as http,
            httpx.AsyncClient(
                base_url="http://cve-source.test", transport=httpx.ASGITransport(app=app),
                event_hooks={"request": [record]},
            ) as source,
        ):
            return await discover_cve(CodeScoringClient(http, 1), CveRecordClient(source), cve, AdvisoryClients(source, source))
    return asyncio.run(scenario())


def test_combines_both_sources_without_duplicate_project_component_pairs(fixture):
    seen = []
    result = lookup(fixture, "CVE-2026-40894", seen)
    assert result["codescoring"]["status"] == "found"
    assert result["cve_cna"]["status"] == "found"
    assert len(result["matches"]) == 1
    assert result["matches"][0]["sources"] == ["codescoring_cve", "cve_cna_purl"]
    assert result["matches"][0]["purl"] == "pkg:nuget/opentelemetry.api@1.9.0"
    assert result["matches"][0]["project"]["version_pk"] == 101
    assert any(r.url.params.get("purl") == "pkg:nuget/opentelemetry.api@1.9.0" for r in seen)
    public = [r for r in seen if r.url.host == "cve-source.test"]
    assert len(public) == 3
    assert all("authorization" not in request.headers for request in public)
    assert public[0].url.path == "/api/cve/CVE-2026-40894"


def test_independent_source_finds_projects_when_codescoring_has_no_cve_match(fixture):
    result = lookup(fixture, "CVE-2026-1234567")
    assert result["codescoring"]["matches"] == []
    assert result["cve_cna"]["status"] == "found"
    assert result["matches"][0]["project"]["name"] == "example/reports-api"
    assert result["matches"][0]["dependency"]["version"] == "2.31.0"


def test_unknown_coordinates_are_reported_without_inventing_purls(fixture):
    fixture["findings"] = []
    fixture["records"]["CVE-2026-40894"]["containers"]["cna"]["affected"] = [
        {"vendor": "Example", "product": "Parser", "versions": [{"version": "1.0", "status": "affected"}]},
    ]
    seen = []
    result = lookup(fixture, "CVE-2026-40894", seen)
    assert result["cve_cna"]["status"] == "unresolved"
    assert result["cve_cna"]["issues"]
    assert result["matches"] == []
    assert not any(r.url.path == "/api/dependencies/" for r in seen)


def test_rejects_fixed_versions_and_other_ecosystems(fixture):
    fixture["findings"] = []
    fixed = deepcopy(fixture["packages"][0])
    fixed.update(pk=999, version="1.15.3", purl="pkg:nuget/opentelemetry.api@1.15.3")
    wrong = deepcopy(fixture["packages"][0])
    wrong.update(pk=998, purl="pkg:npm/opentelemetry.api@1.9.0")
    fixture["packages"] += [fixed, wrong]
    seen = []
    result = lookup(fixture, "CVE-2026-40894", seen)
    assert [r["dependency"]["pk"] for r in result["matches"]] == [715]
    purls = [r.url.params["purl"] for r in seen if "purl" in r.url.params]
    assert purls == ["pkg:nuget/opentelemetry.api@1.9.0"]


def test_missing_record_does_not_remove_codescoring_matches(fixture):
    fixture["records"] = {}
    result = lookup(fixture, "CVE-2026-40894")
    assert result["cve_cna"]["status"] == "not_found"
    assert result["matches"][0]["sources"] == ["codescoring_cve"]


def test_custom_ranges_are_explicitly_unresolved(fixture):
    fixture["findings"] = []
    fixture["records"]["CVE-2026-40894"]["containers"]["cna"]["affected"][0]["versions"][0]["versionType"] = "custom"
    result = lookup(fixture, "CVE-2026-40894")
    assert result["cve_cna"]["status"] == "unresolved"
    assert result["cve_cna"]["issues"]
    assert result["matches"] == []


def test_empty_result_does_not_mean_unresolved(fixture):
    result = lookup(fixture, "CVE-2024-3094")
    assert result["matches"] == []
    assert result["codescoring"]["status"] == "not_found"
    assert result["cve_cna"]["status"] == "not_found"


@pytest.mark.parametrize("body", [[], {}, {"cveMetadata": {"cveId": "CVE-2024-3094", "state": "PUBLISHED"}}])
def test_cve_reader_rejects_wrong_or_incomplete_record(body):
    async def scenario():
        async with httpx.AsyncClient(
            base_url="http://cve-source.test",
            transport=httpx.MockTransport(lambda request: httpx.Response(200, json=body)),
        ) as http:
            with pytest.raises(CveRecordError):
                await CveRecordClient(http).get_record("CVE-2026-40894")
    asyncio.run(scenario())


def test_malformed_project_is_not_treated_as_no_match(fixture):
    del fixture["findings"][0]["project"]
    result = lookup(fixture, "CVE-2026-40894")
    assert result["codescoring"]["status"] == "error"
    assert result["cve_cna"]["matches"]
    assert result["needs_recheck"] is True


def test_unknown_installed_version_is_reported_as_unresolved(fixture):
    fixture["findings"] = []
    fixture["packages"][0].update(version="", purl="pkg:nuget/opentelemetry.api")
    result = lookup(fixture, "CVE-2026-40894")
    assert result["cve_cna"]["status"] == "unresolved"
    assert result["matches"] == []
    assert result["cve_cna"]["issues"]


def test_source_failure_is_not_saved_as_missing_record(fixture):
    async def scenario():
        async with httpx.AsyncClient(
            base_url="http://cve-source.test",
            transport=httpx.MockTransport(lambda request: httpx.Response(503)),
        ) as http:
            with pytest.raises(httpx.HTTPStatusError):
                await CveRecordClient(http).get_record("CVE-2026-40894")
    asyncio.run(scenario())


def test_rejected_record_does_not_create_findings(fixture):
    fixture["findings"] = []
    fixture["records"]["CVE-2026-40894"] = {
        "cveMetadata": {"cveId": "CVE-2026-40894", "state": "REJECTED"},
    }
    result = lookup(fixture, "CVE-2026-40894")
    assert result["cve_cna"]["status"] == "unresolved"
    assert result["matches"] == []


def test_github_and_osv_find_component_without_cna_or_codescoring_links(fixture):
    result=lookup(fixture,'CVE-2099-1111111')
    assert result['codescoring']['matches']==[] and result['cve_cna']['matches']==[]
    assert result['github']['status']==result['osv']['status']=='found'
    assert len(result['matches'])==1
    assert result['matches'][0]['sources']==['github_purl','osv_purl']
    assert result['matches'][0]['project']['name']=='example/reports-api'
    assert result['lookup_status']=='confirmed' and result['needs_recheck'] is False


def test_osv_only_source_finds_component(fixture):
    result=lookup(fixture,'CVE-2099-2222222')
    assert result['osv']['status']=='found'
    assert result['matches'][0]['sources']==['osv_purl']


def test_not_found_is_scheduled_for_recheck(fixture):
    result=lookup(fixture,'CVE-2099-9999999')
    assert result['lookup_status']=='unconfirmed'
    assert result['needs_recheck'] is True


def test_one_source_outage_does_not_remove_other_sources_and_is_not_reported_as_empty(fixture):
    async def scenario():
        app=create_mock_app(discovery=fixture)
        async with (
            httpx.AsyncClient(base_url='http://cs.test',transport=httpx.ASGITransport(app=app),headers={'Authorization':'Token test-token'}) as cs,
            httpx.AsyncClient(base_url='http://cna.test',transport=httpx.MockTransport(lambda r:httpx.Response(503))) as cna,
            httpx.AsyncClient(base_url='http://public.test',transport=httpx.ASGITransport(app=app)) as public,
        ):
            result=await discover_cve(CodeScoringClient(cs,1),CveRecordClient(cna),'CVE-2099-1111111',AdvisoryClients(public,public))
            assert result['cve_cna']['status']=='error'
            assert result['cve_cna']['issues']==['HTTP 503']
            assert result['github']['status']=='found' and result['osv']['status']=='found'
            assert result['lookup_status']=='partial' and result['needs_recheck']
    asyncio.run(scenario())


def test_source_failure_preserves_its_previous_matches_as_stale(fixture):
    async def scenario():
        app=create_mock_app(discovery=fixture)
        async with (
            httpx.AsyncClient(base_url='http://cs.test',transport=httpx.ASGITransport(app=app),headers={'Authorization':'Token test-token'}) as cs,
            httpx.AsyncClient(base_url='http://public.test',transport=httpx.ASGITransport(app=app)) as public,
            httpx.AsyncClient(base_url='http://failed.test',transport=httpx.MockTransport(lambda r:httpx.Response(429))) as failed,
        ):
            client=CodeScoringClient(cs,1)
            before=await discover_cve(client,CveRecordClient(public),'CVE-2099-1111111',AdvisoryClients(public,public))
            after=await discover_cve(client,CveRecordClient(public),'CVE-2099-1111111',AdvisoryClients(failed,public),previous=before)
            assert after['github']['status']=='error' and after['github']['stale'] is True
            assert after['github']['matches']==before['github']['matches']
            assert after['osv']['status']=='found'
            assert after['lookup_status']=='partial'
    asyncio.run(scenario())


def test_repeated_outages_do_not_invent_last_success_time():
    async def scenario():
        async with httpx.AsyncClient(base_url="http://failed.test", transport=httpx.MockTransport(lambda r: httpx.Response(503))) as http:
            client = CodeScoringClient(http, 1)
            records = CveRecordClient(http)
            advisories = AdvisoryClients(http, http)
            before = await discover_cve(client, records, "CVE-2099-9999999", advisories)
            after = await discover_cve(client, records, "CVE-2099-9999999", advisories, previous=before)
            for source in ("codescoring", "cve_cna", "github", "osv"):
                assert before[source]["status"] == after[source]["status"] == "error"
                assert after[source].get("last_success_at") is None
    asyncio.run(scenario())


def test_success_time_survives_repeated_outages(fixture):
    before = lookup(fixture, "CVE-2099-1111111")
    async def scenario():
        async with httpx.AsyncClient(base_url="http://failed.test", transport=httpx.MockTransport(lambda r: httpx.Response(503))) as http:
            client, records, advisories = CodeScoringClient(http, 1), CveRecordClient(http), AdvisoryClients(http, http)
            failed = await discover_cve(client, records, "CVE-2099-1111111", advisories, previous=before)
            again = await discover_cve(client, records, "CVE-2099-1111111", advisories, previous=failed)
            for source in ("codescoring", "cve_cna", "github", "osv"):
                assert again[source]["last_success_at"] == before[source]["checked_at"]
    asyncio.run(scenario())


def test_shared_project_lookup_preserves_cna_applicability_and_version_evidence(fixture):
    product = fixture["records"]["CVE-2026-40894"]["containers"]["cna"]["affected"][0]
    product["platforms"] = ["Linux"]
    product["programFiles"] = ["example.dll"]
    result = lookup(fixture, "CVE-2026-40894")
    match = result["cve_cna"]["matches"][0]
    assert match["project"]["pk"] == 1
    assert match["envs"] == ["bom"]
    assert match["files"] == [{"path": "/app/bom.json", "url": None}]
    assert match["sources"] == ["cve_cna_purl"]
    assert match["evidence"][0]["conditions"] == {"platforms": ["Linux"], "programFiles": ["example.dll"]}
    assert match["evidence"][0]["version_rules"] == product["versions"]
    assert result["cve_cna"]["status"] == "partial"


def test_direct_search_gets_purl_once_for_dependency_in_multiple_projects(fixture):
    fixture["records"] = {}
    second = deepcopy(fixture["findings"][0])
    second["project"] = {"pk": 999, "name": "example/another", "version_pk": 333, "version_name": "abcdef"}
    second["files"] = [{"path": "other/bom.json", "url": None}]
    fixture["findings"].append(second)
    seen = []
    result = lookup(fixture, "CVE-2026-40894", seen)
    assert result["codescoring"]["status"] == "found"
    assert len(result["matches"]) == 2
    assert all(match["purl"] == "pkg:nuget/opentelemetry.api@1.9.0" for match in result["matches"])
    assert len([r for r in seen if r.url.path == "/api/dependencies/715/"]) == 1
    assert result["matches"][1]["locations"][0]["files"] == second["files"]


def test_purl_lookup_failure_keeps_direct_findings_and_schedules_retry(fixture):
    fixture["records"] = {}
    fixture["packages"] = []
    result = lookup(fixture, "CVE-2026-40894")
    assert result["codescoring"]["status"] == "partial"
    assert result["lookup_status"] == "partial" and result["needs_recheck"]
    assert result["matches"][0]["project"]["name"] == "example/orders-api"
    assert "HTTP 404" in result["codescoring"]["issues"][0]


def test_merge_keeps_file_environment_and_parent_associations(fixture):
    occurrence = fixture["occurrences"][0]
    occurrence.update(env="test", files=[{"path": "tests/packages.lock.json", "url": None}],
                      parents=[{"pk": 111, "name": "test-client", "version": "1.2"}],
                      requirement="opentelemetry.api>=1", match_type={"pk": "by_resolve"})
    result = lookup(fixture, "CVE-2026-40894")
    direct, resolved = result["matches"][0]["locations"]
    assert direct["files"] == [{"path": "/app/bom.json", "url": None}]
    assert direct["environments"] == ["bom"] and direct["parents"] is None
    assert resolved["files"] == occurrence["files"] and resolved["environments"] == ["test"]
    assert resolved["parents"] == occurrence["parents"] and resolved["requirement"] == "opentelemetry.api>=1"


def test_wrong_purl_version_is_not_attached_to_direct_finding(fixture):
    fixture["records"] = {}
    fixture["packages"][0]["purl"] = "pkg:nuget/opentelemetry.api@9.0.0"
    result = lookup(fixture, "CVE-2026-40894")
    assert result["codescoring"]["status"] == "partial"
    assert "purl" not in result["matches"][0]
