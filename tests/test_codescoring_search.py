import asyncio
import httpx
import pytest
from service.codescoring import CodeScoringClient, CodeScoringError


def page(rows, next_url=None):
    return {"count": len(rows), "next": next_url, "previous": None, "results": rows}


def test_reads_all_pages_and_checks_exact_cve_without_following_supplied_hosts():
    seen = []
    def handler(request):
        seen.append(request)
        assert request.url.host == "codescoring.test"
        assert request.url.params["search"] == "CVE-2026-40894"
        n = int(request.url.params["page"])
        if n == 1:
            return httpx.Response(200, json=page(
                [{"pk": 1, "vulnerability": {"code": "CVE-2026-40894"}},
                 {"pk": 2, "vulnerability": {"code": "CVE-2026-408940"}}],
                "https://unrelated.example.org/api/other/?page=2&search=wrong",
            ))
        return httpx.Response(200, json=page([{"pk": 3, "vulnerability": {"code": "CVE-2026-40894"}}]))
    async def scenario():
        async with httpx.AsyncClient(base_url="http://codescoring.test", transport=httpx.MockTransport(handler)) as http:
            return await CodeScoringClient(http, 1).find_vulnerable_dependencies("CVE-2026-40894")
    assert [r["pk"] for r in asyncio.run(scenario())] == [1, 3]
    assert len(seen) == 2
    assert all(r.url.path == "/api/vulnerabilities/vulnerable_dependencies/" for r in seen)


def test_failure_on_next_page_does_not_return_a_partial_success():
    def handler(request):
        if request.url.params["page"] == "1":
            return httpx.Response(200, json=page(
                [{"vulnerability": {"code": "CVE-2026-40894"}}], "/api/vulnerabilities/vulnerable_dependencies/?page=2",
            ))
        return httpx.Response(503)
    async def scenario():
        async with httpx.AsyncClient(base_url="http://codescoring.test", transport=httpx.MockTransport(handler)) as http:
            with pytest.raises(httpx.HTTPStatusError):
                await CodeScoringClient(http, 1).find_vulnerable_dependencies("CVE-2026-40894")
    asyncio.run(scenario())


@pytest.mark.parametrize("body", [
    [], {"count": 0, "results": []},
    {"count": 0, "results": [], "next": "?page=2"},
    {"count": 1, "results": [{}], "next": "?page=1"},
    {"count": 1, "results": ["not an object"], "next": None},
])
def test_rejects_broken_pagination(body):
    async def scenario():
        async with httpx.AsyncClient(
            base_url="http://codescoring.test",
            transport=httpx.MockTransport(lambda request: httpx.Response(200, json=body)),
        ) as http:
            with pytest.raises(CodeScoringError):
                _ = [r async for r in CodeScoringClient(http, 1).iter_results("/api/dependencies/", {})]
    asyncio.run(scenario())


@pytest.mark.parametrize("body", [[], {}, {"pk": 999}])
def test_dependency_detail_rejects_wrong_identifier_or_shape(body):
    async def scenario():
        async with httpx.AsyncClient(base_url="http://codescoring.test",
                                    transport=httpx.MockTransport(lambda r: httpx.Response(200, json=body))) as http:
            with pytest.raises(CodeScoringError):
                await CodeScoringClient(http).get_dependency(715)
    asyncio.run(scenario())
