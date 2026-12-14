from contextlib import asynccontextmanager
import re
from typing import AsyncIterator
import httpx
from packageurl import PackageURL


class CodeScoringError(Exception):
    pass

def validate_api_url(value: str) -> str:
    try:
        url = httpx.URL(value)
    except httpx.InvalidURL as exc:
        raise ValueError("CodeScoring URL is invalid") from exc
    if (
        url.scheme not in {"http", "https"}
        or not url.host
        or url.path not in {"", "/"}
        or url.username
        or url.password
        or url.query
        or url.fragment
    ):
        raise ValueError("CodeScoring URL must be an HTTP(S) origin without credentials")
    return str(url).rstrip("/")

class CodeScoringClient:
    def __init__(self, http: httpx.AsyncClient, policy_id: int | None = None, cve_list_path: str | None = None):
        if policy_id is not None and policy_id < 1:
            raise ValueError("Policy ID must be positive")
        if cve_list_path is not None and (
            not cve_list_path.startswith("/") or re.search(r"~(?![01])", cve_list_path)
        ):
            raise ValueError("CVE list path must be a non-empty JSON Pointer within conditions")
        self.http = http
        self.policy_id = policy_id
        self.policy_path = None if policy_id is None else f"/api/policies/{policy_id}/"
        self.cve_list_tokens = None if cve_list_path is None else [
            token.replace("~1", "/").replace("~0", "~")
            for token in cve_list_path[1:].split("/")
        ]

    async def iter_results(self, path: str, params: dict) -> AsyncIterator[dict]:
        page = 1
        while True:
            response = await self.http.get(
                path, params={**params, "page": page, "page_size": 100},
            )
            response.raise_for_status()
            if response.status_code != 200:
                raise CodeScoringError("Expected HTTP 200 when reading search results")
            try:
                data = response.json()
            except ValueError as exc:
                raise CodeScoringError("Search response is not valid JSON") from exc
            if (
                not isinstance(data, dict)
                or type(data.get("count")) is not int
                or data["count"] < 0
                or not isinstance(data.get("results"), list)
                or "next" not in data
            ):
                raise CodeScoringError("Invalid paginated search response")
            for item in data["results"]:
                if not isinstance(item, dict):
                    raise CodeScoringError("Search results must contain objects")
                yield item
            next_url = data["next"]
            if next_url is None:
                return
            if not isinstance(next_url, str) or not next_url or not data["results"]:
                raise CodeScoringError("Invalid next search page")
            try:
                next_pages = httpx.URL(next_url).params.get_list("page")
                if len(next_pages) != 1 or int(next_pages[0]) != page + 1:
                    raise ValueError("Next page must advance by one")
            except (httpx.InvalidURL, ValueError) as exc:
                raise CodeScoringError("Invalid next search page") from exc
            # Only use the page number. Keep the original route and filters;
            # never forward the token to an address from a response body.
            page += 1

    async def find_vulnerable_dependencies(self, cve: str) -> list[dict]:
        matches = []
        async for item in self.iter_results(
            "/api/vulnerabilities/vulnerable_dependencies/", {"search": cve},
        ):
            vulnerability = item.get("vulnerability")
            if not isinstance(vulnerability, dict) or not isinstance(vulnerability.get("code"), str):
                raise CodeScoringError("Search result has no vulnerability code")
            if vulnerability["code"] == cve:
                matches.append(item)
        return matches

    async def get_dependency(self, dependency_id: int) -> dict:
        response = await self.http.get(f"/api/dependencies/{dependency_id}/")
        response.raise_for_status()
        if response.status_code != 200:
            raise CodeScoringError("Expected HTTP 200 when reading the dependency")
        try:
            package = response.json()
        except ValueError as exc:
            raise CodeScoringError("Dependency response is not valid JSON") from exc
        if not isinstance(package, dict) or type(package.get("pk")) is not int or package["pk"] != dependency_id:
            raise CodeScoringError("Response is not the selected dependency")
        return package

    async def find_packages(self, search: str) -> list[dict]:
        return [item async for item in self.iter_results("/api/dependencies/", {"search": search})]

    async def find_package_by_purl(self, purl: str) -> list[dict]:
        expected = PackageURL.from_string(purl)
        matches = []
        async for item in self.iter_results("/api/dependencies/", {"purl": purl}):
            try:
                actual = PackageURL.from_string(item["purl"])
            except (KeyError, TypeError, ValueError) as exc:
                raise CodeScoringError("Catalog package has no valid PURL") from exc
            if actual == expected:
                matches.append(item)
        return matches

    async def find_package_occurrences(self, dependency_id: int) -> list[dict]:
        return [item async for item in self.iter_results(
            "/api/dependencies/occurrences/", {"dependency": dependency_id},
        )]

    async def get_policy(self) -> dict:
        if self.policy_path is None:
            raise CodeScoringError("Policy ID is not configured")
        response = await self.http.get(self.policy_path)
        response.raise_for_status()
        if response.status_code != 200:
            raise CodeScoringError("Expected HTTP 200 when reading the policy")
        try:
            policy = response.json()
        except ValueError as exc:
            raise CodeScoringError("Policy response is not valid JSON") from exc
        if not isinstance(policy, dict) or policy.get("pk") != self.policy_id:
            raise CodeScoringError("Response is not the selected policy")
        if not isinstance(policy.get("conditions"), dict):
            raise CodeScoringError("Policy conditions must be an object")
        return policy

    async def update_conditions(self, conditions: dict) -> None:
        if self.policy_path is None:
            raise CodeScoringError("Policy ID is not configured")
        if not isinstance(conditions, dict):
            raise ValueError("Policy conditions must be an object")
        response = await self.http.patch(self.policy_path, json={"conditions": conditions})
        response.raise_for_status()
        if response.status_code != 200:
            raise CodeScoringError("Expected HTTP 200 when updating the policy")

        confirmed = await self.get_policy()
        if confirmed["conditions"] != conditions:
            raise CodeScoringError("Policy update was not confirmed by a subsequent GET")

    def get_cve_list(self, conditions: dict) -> list[str]:
        if self.cve_list_tokens is None:
            raise CodeScoringError("CVE list path is not configured")
        node = conditions
        try:
            for token in self.cve_list_tokens:
                if isinstance(node, dict):
                    node = node[token]
                elif isinstance(node, list) and re.fullmatch(r"0|[1-9][0-9]*", token):
                    node = node[int(token)]
                else:
                    raise CodeScoringError("CVE list path does not resolve in policy conditions")
        except (KeyError, IndexError) as exc:
            raise CodeScoringError("CVE list path does not exist in policy conditions") from exc
        if not isinstance(node, list) or not all(isinstance(item, str) for item in node):
            raise CodeScoringError("Configured CVE list must be an array of strings")
        return node


@asynccontextmanager
async def create_codescoring_client(
    url: str, token: str, policy_id: int | None = None, cve_list_path: str | None = None,
) -> AsyncIterator[CodeScoringClient]:
    url = validate_api_url(url)
    if not token:
        raise ValueError("CODESCORING_TOKEN must not be empty")
    async with httpx.AsyncClient(
        base_url=url,
        headers={"Authorization": f"Token {token}", "Accept": "application/json"},
        timeout=10,
        follow_redirects=False,
        trust_env=False,
    ) as http:
        yield CodeScoringClient(http, policy_id, cve_list_path)
