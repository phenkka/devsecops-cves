from contextlib import asynccontextmanager
from typing import AsyncIterator
import httpx
from service.codescoring import validate_api_url


class CveRecordError(Exception):
    pass


class CveRecordClient:
    def __init__(self, http: httpx.AsyncClient):
        self.http = http

    async def get_record(self, cve: str) -> dict | None:
        response = await self.http.get(f"/api/cve/{cve}")
        if response.status_code == 404:
            return None
        response.raise_for_status()
        if response.status_code != 200:
            raise CveRecordError("Expected HTTP 200 when reading a CVE record")
        try:
            data = response.json()
        except ValueError as exc:
            raise CveRecordError("CVE record is not valid JSON") from exc
        metadata = data.get("cveMetadata") if isinstance(data, dict) else None
        if (
            not isinstance(metadata, dict)
            or metadata.get("cveId") != cve
            or not isinstance(metadata.get("state"), str)
            or metadata.get("state") not in {"PUBLISHED", "REJECTED", "RESERVED"}
        ):
            raise CveRecordError("Response is not the selected CVE record")
        if metadata["state"] == "PUBLISHED":
            containers = data.get("containers")
            cna = containers.get("cna") if isinstance(containers, dict) else None
            if not isinstance(cna, dict) or not isinstance(cna.get("affected"), list):
                raise CveRecordError("Published CVE record has no affected products")
        return data


@asynccontextmanager
async def create_cve_record_client(url: str) -> AsyncIterator[CveRecordClient]:
    url = validate_api_url(url)
    async with httpx.AsyncClient(
        base_url=url, headers={"Accept": "application/json"}, timeout=10,
        follow_redirects=False, trust_env=False,
    ) as http:
        yield CveRecordClient(http)
