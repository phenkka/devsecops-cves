import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import httpx
from pydantic import BaseModel, ConfigDict, Field
from service.codescoring import validate_api_url


TEST_NAME = "cves"
ENGAGEMENT_NAME = "main"


class DefectDojoError(Exception):
    pass

class DefectDojoProductError(DefectDojoError):
    """A completed lookup found no unambiguous Product; do not retry this project."""


class ProjectTarget(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    product_id: int = Field(gt=0)
    engagement_id: int = Field(gt=0)
    test_id: int = Field(gt=0)

class DefectDojoClient:
    def __init__(self, http: httpx.AsyncClient):
        self.http = http

    async def request(self, method: str, path: str, expected: int, **kwargs) -> dict:
        response = await self.http.request(method, path, **kwargs)
        response.raise_for_status()
        if response.status_code != expected:
            raise DefectDojoError(f"Expected HTTP {expected} from DefectDojo")
        try:
            result = response.json()
        except ValueError as exc:
            raise DefectDojoError("DefectDojo response is not JSON") from exc
        if not isinstance(result, dict):
            raise DefectDojoError("DefectDojo response must be an object")
        return result

    async def validate_target(self, target: ProjectTarget, project_name: str) -> int:
        test = await self.request("GET", f"/api/v2/tests/{target.test_id}/", 200)
        engagement = await self.request("GET", f"/api/v2/engagements/{target.engagement_id}/", 200)
        product = await self.request("GET", f"/api/v2/products/{target.product_id}/", 200)
        if (type(test.get("id")) is not int or test["id"] != target.test_id
            or type(test.get("engagement")) is not int or test["engagement"] != target.engagement_id
            or type(engagement.get("id")) is not int or engagement["id"] != target.engagement_id
            or type(engagement.get("product")) is not int or engagement["product"] != target.product_id
            or type(product.get("id")) is not int or product["id"] != target.product_id
            or type(test.get("test_type")) is not int or test["test_type"] < 1
            or product.get("name") != project_name or engagement.get("name") != ENGAGEMENT_NAME
            or test.get("title") != TEST_NAME or test.get("test_type_name") != TEST_NAME):
            raise DefectDojoError("Test must belong to the exact Product, its main Engagement and cves test type")
        return test["test_type"]

    async def iter_results(self, path: str, params: dict):
        offset = 0
        while True:
            page = await self.request("GET", path, 200, params={**params, "limit": 100, "offset": offset})
            if (type(page.get("count")) is not int or page["count"] < 0
                or not isinstance(page.get("results"), list) or "next" not in page):
                raise DefectDojoError("Invalid DefectDojo pagination")
            for row in page["results"]:
                if not isinstance(row, dict):
                    raise DefectDojoError("DefectDojo search must return objects")
                yield row
            if page["next"] is None:
                if offset + len(page["results"]) < page["count"]:
                    raise DefectDojoError("DefectDojo search returned an incomplete result")
                break
            try:
                values = httpx.URL(page["next"]).params.get_list("offset")
                if len(values) != 1 or int(values[0]) != offset + len(page["results"]) or not page["results"]:
                    raise ValueError("Invalid next offset")
            except (TypeError, ValueError, httpx.InvalidURL) as exc:
                raise DefectDojoError("Invalid next DefectDojo page") from exc
            offset += len(page["results"])

    async def find_one(
        self, path: str, params: dict, expected: dict, *, optional: bool = False,
        lookup_error: type[DefectDojoError] = DefectDojoError,
    ) -> dict | None:
        matches = []
        async for row in self.iter_results(path, params):
            if all(type(row.get(key)) is type(value) and row[key] == value for key, value in expected.items()):
                if type(row.get("id")) is not int or row["id"] < 1:
                    raise DefectDojoError("DefectDojo search result has no positive ID")
                matches.append(row)
        if len(matches) > 1:
            raise lookup_error(f"Multiple exact matches in {path}: {expected}; manual reconciliation required")
        if not matches and not optional:
            raise lookup_error(f"No exact match in {path}: {expected}")
        return matches[0] if matches else None

    async def resolve_target(self, project_name: str, ensure_owned) -> ProjectTarget:
        if not isinstance(project_name, str) or not project_name.strip():
            raise DefectDojoError("CodeScoring project has no name")
        product = await self.find_one(
            "/api/v2/products/", {"name_exact": project_name}, {"name": project_name},
            lookup_error=DefectDojoProductError,
        )
        engagement = await self.find_one("/api/v2/engagements/", {"product": product["id"], "name": ENGAGEMENT_NAME},
                                         {"product": product["id"], "name": ENGAGEMENT_NAME})
        test_params = {"engagement": engagement["id"], "title": TEST_NAME}
        test = await self.find_one("/api/v2/tests/", test_params, test_params, optional=True)
        if test is None:
            test_type = await self.find_one("/api/v2/test_types/", {"name": TEST_NAME}, {"name": TEST_NAME}, optional=True)
            if test_type is None:
                await ensure_owned()
                await self.request("POST", "/api/v2/test_types/", 201, json={
                    "name": TEST_NAME, "static_tool": True, "dynamic_tool": False, "active": True,
                })
                test_type = await self.find_one("/api/v2/test_types/", {"name": TEST_NAME}, {"name": TEST_NAME})
            if test_type.get("active") is not True:
                raise DefectDojoError("cves test type is not active")
            now = datetime.now(timezone.utc).isoformat()
            await ensure_owned()
            await self.request("POST", "/api/v2/tests/", 201, json={
                **test_params, "test_type": test_type["id"], "target_start": now, "target_end": now,
            })
            test = await self.find_one("/api/v2/tests/", test_params, test_params)
        return ProjectTarget(product_id=product["id"], engagement_id=engagement["id"], test_id=test["id"])

    async def find_finding(self, test_id: int, unique_id: str) -> dict | None:
        return await self.find_one("/api/v2/findings/", {"test": test_id, "unique_id_from_tool": unique_id},
                                   {"test": test_id, "unique_id_from_tool": unique_id}, optional=True)

    async def upsert_finding(self, target: ProjectTarget, body: dict, found_by: int, ensure_owned) -> int:
        existing = await self.find_finding(target.test_id, body["unique_id_from_tool"])
        await ensure_owned()
        if existing is None:
            result = await self.request("POST", "/api/v2/findings/", 201, json={
                **body, "test": target.test_id, "found_by": [found_by], "active": True, "verified": False,
            })
        else:
            result = await self.request("PATCH", f"/api/v2/findings/{existing['id']}/", 200, json=body)
        finding_id = result.get("id")
        if type(finding_id) is not int or finding_id < 1:
            raise DefectDojoError("Finding response has no positive ID")
        if existing is not None and finding_id != existing["id"]:
            raise DefectDojoError("Finding update returned a different ID")
        confirmed = await self.request("GET", f"/api/v2/findings/{finding_id}/", 200)
        if (type(confirmed.get("id")) is not int or confirmed["id"] != finding_id
            or type(confirmed.get("test")) is not int or confirmed["test"] != target.test_id
            or confirmed.get("unique_id_from_tool") != body["unique_id_from_tool"]):
            raise DefectDojoError("Finding placement was not confirmed")
        return finding_id


@asynccontextmanager
async def create_defectdojo_client():
    enabled = os.getenv("DEFECTDOJO_ENABLED", "false").lower()
    if enabled not in {"true", "false"}:
        raise ValueError("DEFECTDOJO_ENABLED must be true or false")
    if enabled == "false":
        yield None
        return
    url = validate_api_url(os.environ["DEFECTDOJO_URL"])
    token = os.environ["DEFECTDOJO_TOKEN"]
    if not token:
        raise ValueError("DEFECTDOJO_TOKEN must not be empty")
    async with httpx.AsyncClient(
        base_url=url, headers={"Authorization": f"Token {token}", "Accept": "application/json"},
        timeout=10, follow_redirects=False, trust_env=False,
    ) as http:
        yield DefectDojoClient(http)
