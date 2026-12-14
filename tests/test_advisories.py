import asyncio
from copy import deepcopy
import httpx
import pytest
from service.funcs.utils.advisories import AdvisoryClients, AdvisoryError, create_advisory_clients
from service.funcs.utils.advisory_matching import advisory_coordinates, github_affected, osv_affected
from service.funcs.utils.purl_matching import UnsupportedPackage


CVE = "CVE-2099-1111111"
GHSA = "GHSA-xxxx-xxxx-0001"


def test_resolves_osv_record_using_ghsa_alias_and_deduplicates():
    seen = []
    def respond(request):
        seen.append(request.url.path)
        if request.url.path.endswith(CVE):
            return httpx.Response(404)
        return httpx.Response(200, json={"id": GHSA, "aliases": [CVE], "affected": []})
    async def scenario():
        async with httpx.AsyncClient(base_url="https://osv.test", transport=httpx.MockTransport(respond)) as http:
            rows = await AdvisoryClients(http, http).osv_records(CVE, [GHSA, GHSA])
            assert len(rows) == 1 and rows[0]["id"] == GHSA
    asyncio.run(scenario())
    assert seen == [f"/v1/vulns/{CVE}", f"/v1/vulns/{GHSA}"]


@pytest.mark.parametrize("data", [[], {}, {"id": GHSA, "aliases": ["CVE-2099-9999999"], "affected": []},
                                       {"id": CVE, "aliases": "bad", "affected": []}])
def test_rejects_malformed_or_unrelated_osv_response(data):
    async def scenario():
        async with httpx.AsyncClient(base_url="https://osv.test", transport=httpx.MockTransport(lambda r: httpx.Response(200,json=data))) as http:
            with pytest.raises(AdvisoryError):
                await AdvisoryClients(http,http).osv_records(CVE, [])
    asyncio.run(scenario())


def test_reads_all_github_pages_preserving_cve_filter():
    seen=[]
    def respond(request):
        seen.append(request)
        row={"ghsa_id": GHSA,"cve_id": CVE,"vulnerabilities": []}
        headers={"Link": '<https://github.test/advisories?after=cursor-2>; rel="next"'} if len(seen)==1 else {}
        return httpx.Response(200,json=[row],headers=headers)
    async def scenario():
        async with httpx.AsyncClient(base_url="https://github.test",transport=httpx.MockTransport(respond)) as http:
            assert len(await AdvisoryClients(http,http).github_advisories(CVE))==2
    asyncio.run(scenario())
    assert all(r.url.params['cve_id']==CVE for r in seen)
    assert seen[1].url.params['after']=='cursor-2'


def test_rejects_foreign_github_pagination_without_forwarding_credentials():
    seen=[]
    def respond(request):
        seen.append(request)
        return httpx.Response(200,json=[{"ghsa_id":GHSA,"cve_id":CVE,"vulnerabilities":[]}],
                              headers={"Link":'<https://foreign.test/advisories?after=x>; rel="next"'})
    async def scenario():
        async with httpx.AsyncClient(base_url="https://github.test",headers={"Authorization":"Bearer private"},transport=httpx.MockTransport(respond)) as http:
            with pytest.raises(AdvisoryError):
                await AdvisoryClients(http,http).github_advisories(CVE)
    asyncio.run(scenario())
    assert len(seen)==1 and seen[0].url.host=='github.test'


def test_public_clients_use_separate_credentials(monkeypatch):
    original=httpx.AsyncClient
    clients=[]
    def factory(**kwargs):
        assert kwargs['trust_env'] is False and kwargs['follow_redirects'] is False
        http=original(**kwargs,transport=httpx.MockTransport(lambda r:httpx.Response(404)))
        clients.append(http)
        return http
    monkeypatch.setattr('service.funcs.utils.advisories.httpx.AsyncClient',factory)
    async def scenario():
        async with create_advisory_clients('https://github.test','https://osv.test','github-secret'):
            assert clients[0].headers['Authorization']=='Bearer github-secret'
            assert 'authorization' not in clients[1].headers
    asyncio.run(scenario())


@pytest.mark.parametrize('ecosystem,name,expected',[
    ('pip','Requests','pkg:pypi/requests'),('npm','@scope/parser','pkg:npm/%40scope/parser'),
    ('maven','org.example:parser','pkg:maven/org.example/parser'),('nuget','Parser','pkg:nuget/Parser'),
    ('go','example.org/team/parser','pkg:golang/example.org/team/parser'),
    ('composer','vendor/parser','pkg:composer/vendor/parser'),('rust','parser','pkg:cargo/parser'),
])
def test_package_coordinates_preserve_ecosystem_and_namespace(ecosystem,name,expected):
    assert advisory_coordinates({'ecosystem':ecosystem,'name':name}).to_string()==expected


def test_conflicting_purl_is_not_used():
    with pytest.raises(UnsupportedPackage):
        advisory_coordinates({'ecosystem':'pip','name':'requests','purl':'pkg:npm/requests'})


@pytest.mark.parametrize('rule,version,kind,expected',[
    ('>= 2.0.0, < 2.32.0','2.31.0','pypi','affected'),
    ('>= 2.0.0, < 2.32.0','2.32.0','pypi','unaffected'),
    ('<= 1.0.0','1.0.0','nuget','affected'),
    ('< 1.0.0 || >= 2.0.0, < 3.0.0','2.5.0','npm','affected'),
    ('^1.0.0','1.1.0','npm','unknown'),('>= 1.*','1.1.0','npm','unknown'),
])
def test_github_range_boundaries(rule,version,kind,expected):
    assert github_affected(rule,version,kind)==expected


@pytest.mark.parametrize('version,expected',[
    ('0.9.0','unaffected'),('1.0.0','affected'),('1.9.0','affected'),('2.0.0','unaffected'),
    ('3.0.0','affected'),('4.0.0','unaffected'),
])
def test_osv_multiple_introductions_and_fixes(version,expected):
    affected={'ranges':[{'type':'SEMVER','events':[{'introduced':'1.0.0'},{'fixed':'2.0.0'},
                                                 {'introduced':'3.0.0'},{'fixed':'4.0.0'}]}]}
    assert osv_affected(affected,version,'npm')==expected


def test_osv_last_affected_is_inclusive_and_limit_is_exclusive():
    affected={'ranges':[{'type':'ECOSYSTEM','events':[{'introduced':'0'},{'last_affected':'2.31.0'}]}]}
    assert osv_affected(affected,'2.31.0','pypi')=='affected'
    assert osv_affected(affected,'2.32.0','pypi')=='unaffected'
    affected['ranges'][0]['events']=[{'introduced':'0'},{'limit':'2.31.0'}]
    assert osv_affected(affected,'2.31.0','pypi')=='unaffected'
    assert osv_affected(affected,'2.30.0','pypi')=='affected'


def test_osv_uses_explicit_versions_and_reports_unsupported_git_ranges():
    affected={'versions':['1.0.0'],'ranges':[{'type':'GIT','events':[{'introduced':'abcdef'}]}]}
    assert osv_affected(affected,'1.0.0','npm')=='affected'
    assert osv_affected(affected,'2.0.0','npm')=='unknown'
