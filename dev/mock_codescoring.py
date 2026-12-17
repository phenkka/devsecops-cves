"""Local HTTP stub backed by the supplied CodeScoring policy JSON."""

from copy import deepcopy
import json
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict

class MockPolicyPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    conditions: dict[str, Any]


def require_test_token(authorization: Annotated[str | None, Header()] = None) -> None:
    if authorization != "Token test-token":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid test token")


def create_mock_app(policy: dict | None = None, discovery: dict | None = None) -> FastAPI:
    app = FastAPI(title="CodeScoring API mock (local testing only)")
    if policy is None:
        policy = json.loads(Path(__file__).with_name("policy.json").read_text())
    app.state.policy = deepcopy(policy)
    if discovery is None:
        discovery = json.loads(Path(__file__).with_name("discovery.json").read_text())
    app.state.discovery = deepcopy(discovery)

    def paginate(rows: list, request: Request, page: int, page_size: int) -> dict:
        start = (page - 1) * page_size
        return {
            "count": len(rows),
            "next": str(request.url.include_query_params(page=page + 1)) if start + page_size < len(rows) else None,
            "previous": str(request.url.include_query_params(page=page - 1)) if page > 1 else None,
            "results": deepcopy(rows[start:start + page_size]),
        }

    @app.get("/api/vulnerabilities/vulnerable_dependencies/", dependencies=[Depends(require_test_token)])
    async def find_vulnerable_dependencies(
        request: Request, search: str = "", page: int = Query(1, ge=1),
        page_size: int = Query(100, ge=1, le=100),
    ) -> dict:
        rows = [row for row in request.app.state.discovery.get("findings", [])
                if search in row["vulnerability"]["code"]]
        return paginate(rows, request, page, page_size)

    @app.get("/api/dependencies/", dependencies=[Depends(require_test_token)])
    async def find_packages(
        request: Request, search: str = "", purl: str | None = None,
        page: int = Query(1, ge=1), page_size: int = Query(100, ge=1, le=100),
    ) -> dict:
        rows = [row for row in request.app.state.discovery.get("packages", [])
                if search.lower() in (row["name"] + (row.get("purl") or "")).lower()
                and (purl is None or row["purl"] == purl)]
        return paginate(rows, request, page, page_size)

    @app.get("/api/dependencies/occurrences/", dependencies=[Depends(require_test_token)])
    async def find_occurrences(
        request: Request, dependency: int, page: int = Query(1, ge=1),
        page_size: int = Query(100, ge=1, le=100),
    ) -> dict:
        rows = [{k: v for k, v in row.items() if k != "dependency"}
                for row in request.app.state.discovery.get("occurrences", [])
                if row["dependency"] == dependency]
        return paginate(rows, request, page, page_size)

    @app.get("/api/dependencies/{dependency_id}/", dependencies=[Depends(require_test_token)])
    async def get_dependency(dependency_id: int, request: Request) -> dict:
        for package in request.app.state.discovery.get("packages", []):
            if package["pk"] == dependency_id:
                return deepcopy(package)
        raise HTTPException(status_code=404, detail="Dependency not found")

    @app.get("/api/cve/{cve}")
    async def get_cve_record(cve: str, request: Request) -> dict:
        record = request.app.state.discovery.get("records", {}).get(cve)
        if record is None:
            raise HTTPException(status_code=404, detail="CVE record not found")
        return deepcopy(record)

    @app.get("/advisories")
    async def github_advisories(
        request: Request, cve_id: str, per_page: int = Query(100, ge=1, le=100),
        after: int = Query(0, ge=0), type: str = "reviewed",
    ):
        from fastapi.responses import JSONResponse
        rows = request.app.state.discovery.get("github_advisories", {}).get(cve_id, [])
        headers = {}
        if after + per_page < len(rows):
            headers["Link"] = f'<{request.url.include_query_params(after=after + per_page)}>; rel="next"'
        return JSONResponse(deepcopy(rows[after:after + per_page]), headers=headers)

    @app.get("/v1/vulns/{identifier}")
    async def osv_record(identifier: str, request: Request) -> dict:
        record = request.app.state.discovery.get("osv_records", {}).get(identifier)
        if record is None:
            raise HTTPException(status_code=404, detail="OSV record not found")
        return deepcopy(record)

    @app.get("/api/policies/", dependencies=[Depends(require_test_token)])
    async def list_policies(request: Request) -> dict[str, Any]:
        return {"count": 1, "next": None, "previous": None, "results": [deepcopy(request.app.state.policy)]}

    @app.get("/api/policies/{policy_id}/", dependencies=[Depends(require_test_token)])
    async def get_policy(policy_id: int, request: Request) -> dict[str, Any]:
        if policy_id != request.app.state.policy["pk"]:
            raise HTTPException(status_code=404, detail="Policy not found")
        return deepcopy(request.app.state.policy)

    @app.patch("/api/policies/{policy_id}/", dependencies=[Depends(require_test_token)])
    async def patch_policy(policy_id: int, payload: MockPolicyPatch, request: Request) -> dict[str, Any]:
        if policy_id != request.app.state.policy["pk"]:
            raise HTTPException(status_code=404, detail="Policy not found")
        request.app.state.policy["conditions"] = deepcopy(payload.conditions)
        return deepcopy(request.app.state.policy)

    return app


app = create_mock_app()
