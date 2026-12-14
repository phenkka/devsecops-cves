from contextlib import asynccontextmanager
import re
from typing import AsyncIterator
import httpx
from service.codescoring import validate_api_url


class AdvisoryError(ValueError):
    pass

class AdvisoryClients:
    def __init__(self, github: httpx.AsyncClient, osv: httpx.AsyncClient):
        self.github = github
        self.osv = osv

    async def github_advisories(self, cve: str) -> list[dict]:
        params = {"cve_id": cve, "type": "reviewed", "per_page": 100}
        rows, seen = [], set()
        while True:
            response = await self.github.get("/advisories", params=params)
            response.raise_for_status()
            if response.status_code != 200:
                raise AdvisoryError("Expected HTTP 200 from GitHub")
            data = response.json()
            if not isinstance(data, list):
                raise AdvisoryError("GitHub advisories must be an array")
            for row in data:
                if (not isinstance(row, dict) or row.get("cve_id") != cve
                    or not isinstance(row.get("ghsa_id"), str)
                    or not re.fullmatch(r"GHSA-[a-z0-9-]+", row["ghsa_id"])
                    or not isinstance(row.get("vulnerabilities"), list)):
                    raise AdvisoryError("GitHub returned an invalid or unrelated advisory")
                rows.append(row)
            next_link = response.links.get("next", {}).get("url")
            if not next_link:
                return rows
            url = httpx.URL(next_link)
            base = self.github.base_url
            if (not data or (url.scheme, url.host, url.port, url.path) !=
                (base.scheme, base.host, base.port, "/advisories") or url.username or url.password):
                raise AdvisoryError("Invalid GitHub pagination link")
            after, page = url.params.get_list("after"), url.params.get_list("page")
            if bool(after) == bool(page) or len(after or page) != 1:
                raise AdvisoryError("Invalid GitHub pagination cursor")
            field, value = ("after", after[0]) if after else ("page", page[0])
            if not value or (field, value) in seen:
                raise AdvisoryError("Repeated GitHub pagination cursor")
            if field == "page" and (not value.isdigit() or int(value) < 2):
                raise AdvisoryError("Invalid GitHub page")
            seen.add((field, value))
            params = {"cve_id": cve, "type": "reviewed", "per_page": 100, field: value}

    async def osv_records(self, cve: str, aliases: list[str]) -> list[dict]:
        rows = {}
        for identifier in dict.fromkeys([cve, *aliases]):
            if not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]+", identifier):
                raise AdvisoryError("Invalid advisory identifier")
            response = await self.osv.get(f"/v1/vulns/{identifier}")
            if response.status_code == 404:
                continue
            response.raise_for_status()
            if response.status_code != 200:
                raise AdvisoryError("Expected HTTP 200 from OSV")
            row = response.json()
            if not isinstance(row, dict) or not isinstance(row.get("id"), str):
                raise AdvisoryError("Invalid OSV record")
            identifiers = row.get("aliases", [])
            if not isinstance(identifiers, list) or not all(isinstance(item, str) for item in identifiers):
                raise AdvisoryError("Invalid OSV aliases")
            identifiers = [row["id"], *identifiers]
            if identifier not in identifiers or cve not in identifiers or not isinstance(row.get("affected"), list):
                raise AdvisoryError("OSV returned an invalid or unrelated record")
            rows[row["id"]] = row
        return list(rows.values())

@asynccontextmanager
async def create_advisory_clients(
    github_url: str, osv_url: str, github_token: str = "",
) -> AsyncIterator[AdvisoryClients]:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2026-03-10"}
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"
    async with (
        httpx.AsyncClient(base_url=validate_api_url(github_url), headers=headers, timeout=10,
                          follow_redirects=False, trust_env=False) as github,
        httpx.AsyncClient(base_url=validate_api_url(osv_url), headers={"Accept": "application/json"},
                          timeout=10, follow_redirects=False, trust_env=False) as osv,
    ):
        yield AdvisoryClients(github, osv)
