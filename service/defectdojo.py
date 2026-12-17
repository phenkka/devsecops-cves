import os
from contextlib import asynccontextmanager
import httpx
from service.codescoring import validate_api_url
from service.funcs.utils.domains import DEFAULT_PRIORITY_DOMAINS, priority_domains


class DefectDojoError(Exception):
    pass

class DefectDojoProductError(DefectDojoError):
    """A completed lookup found no unambiguous Product; do not retry this project."""


class DefectDojoClient:
    def __init__(self, http: httpx.AsyncClient, domains: tuple[str, ...] = ()):
        self.http = http
        self.domains = domains

    async def get(self, path: str, **kwargs) -> dict:
        response = await self.http.get(path, **kwargs)
        response.raise_for_status()
        if response.status_code != 200:
            raise DefectDojoError("Expected HTTP 200 from DefectDojo")
        try:
            result = response.json()
        except ValueError as exc:
            raise DefectDojoError("DefectDojo response is not JSON") from exc
        if not isinstance(result, dict):
            raise DefectDojoError("DefectDojo response must be an object")
        return result

    async def iter_results(self, path: str, params: dict):
        offset = 0
        while True:
            page = await self.get(path, params={**params, "limit": 100, "offset": offset})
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

    async def find_product(self, project_name: str) -> dict:
        if not isinstance(project_name, str) or not project_name.strip():
            raise DefectDojoError("CodeScoring project has no name")
        matches = []
        async for row in self.iter_results("/api/v2/products/", {"name_exact": project_name}):
            if not isinstance(row.get("name"), str):
                raise DefectDojoError("Product has no name")
            if row["name"] == project_name:
                if type(row.get("id")) is not int or row["id"] < 1:
                    raise DefectDojoError("Product has no positive ID")
                matches.append(row)
        if not matches:
            raise DefectDojoProductError(f"Product not found for project {project_name!r}")
        if len(matches) > 1:
            raise DefectDojoProductError(f"Multiple Products have the exact project name {project_name!r}")
        return matches[0]

    async def get_endpoints(self, product_id: int) -> list[dict]:
        endpoints = {}
        async for row in self.iter_results("/api/v2/endpoints/", {"product": product_id}):
            if type(row.get("product")) is not int:
                raise DefectDojoError("Endpoint has no numeric Product ID")
            if row["product"] != product_id:
                continue
            if type(row.get("id")) is not int or row["id"] < 1 or not isinstance(row.get("host"), str):
                raise DefectDojoError("Endpoint has no positive ID or hostname")
            endpoint = {field: row.get(field) for field in ["id", "host", "protocol", "port", "path", "status"]}
            if row["id"] in endpoints and endpoints[row["id"]] != endpoint:
                raise DefectDojoError("Conflicting endpoint records")
            endpoints[row["id"]] = endpoint
        return list(endpoints.values())


def defectdojo_enabled() -> bool:
    enabled = os.getenv("DEFECTDOJO_ENABLED", "false").lower()
    if enabled not in {"true", "false"}:
        raise ValueError("DEFECTDOJO_ENABLED must be true or false")
    return enabled == "true"


@asynccontextmanager
async def create_defectdojo_client():
    if not defectdojo_enabled():
        yield None
        return
    url = validate_api_url(os.environ["DEFECTDOJO_URL"])
    token = os.environ["DEFECTDOJO_TOKEN"]
    if not token:
        raise ValueError("DEFECTDOJO_TOKEN must not be empty")
    domains = priority_domains(os.getenv("DEFECTDOJO_PRIORITY_DOMAINS", DEFAULT_PRIORITY_DOMAINS))
    async with httpx.AsyncClient(
        base_url=url, headers={"Authorization": f"Token {token}", "Accept": "application/json"},
        timeout=10, follow_redirects=False, trust_env=False,
    ) as http:
        yield DefectDojoClient(http, domains)
