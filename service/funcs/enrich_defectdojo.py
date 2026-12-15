import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import httpx
from redis.asyncio import Redis
from service.defectdojo import DefectDojoClient, DefectDojoError, DefectDojoProductError
from service.funcs.utils.domains import matched_domain
from service.funcs.utils.product_metadata import product_metadata
from service.funcs.utils.leases import LeaseLost, hold_lease
from service.schemas import AlertData, DefectDojoEndpoint
from service.storage import RequestStore


logger = logging.getLogger(__name__)
PRIORITY_RULE = "external_or_domain_v1"


def error_reason(exc: Exception) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        return f"DefectDojo HTTP {exc.response.status_code}"
    return str(exc) if isinstance(exc, DefectDojoError) else type(exc).__name__



async def enrich_request(redis: Redis, client: DefectDojoClient, key: str, retry_interval: float = 60) -> bool:
    if not 0 < retry_interval <= 86400:
        raise ValueError("DefectDojo retry interval must be between 0 and 86400 seconds")
    origin = hashlib.sha256(str(client.http.base_url).encode()).hexdigest()
    try:
        async with hold_lease(redis, f"{key}:lock") as claim:
            if claim is None:
                return False
            async with hold_lease(redis, f"cve:defectdojo:{origin}:lock") as guard:
                if guard is None:
                    return False
                store = RequestStore(claim, guard, key)
                fields = await redis.hgetall(key)
                if not fields:
                    await store.finish_defectdojo({}, None, missing=True)
                    return False
                if fields.get("status") != "ready":
                    return False
                alert = AlertData.model_validate_json(fields["alert"])
                previous = json.loads(fields.get("defectdojo_endpoints") or "{}")
                old = {(row["project_id"], row["project_name"]): row for row in previous.get("projects", [])}
                skipped = dict(previous.get("skipped_projects", {}))
                projects = dict.fromkeys((match["project"]["pk"], match["project"]["name"])
                                         for cve in alert.cves for match in cve.matches)
                results = {identity: row for identity, row in old.items() if identity in projects}
                deadline = asyncio.get_running_loop().time() + 30
                completed = 0
                for project_id, name in projects:
                    identity = (project_id, name)
                    before = old.get(identity, {})
                    if (before.get("status") == "checked" and before.get("revision") == alert.revision
                        and before.get("domains") == list(client.domains) and before.get("priority_rule") == PRIORITY_RULE):
                        completed += 1
                        continue
                    row = {"project_id": project_id, "project_name": name, "product_id": before.get("product_id"),
                           "status": "error", "priority": before.get("priority", "normal"),
                           "priority_endpoints": before.get("priority_endpoints", []),
                           "endpoint_count": before.get("endpoint_count"), "checked_at": before.get("checked_at"),
                           "stale": before.get("checked_at") is not None, "error": None, "revision": alert.revision,
                           "domains": list(client.domains), "priority_rule": PRIORITY_RULE,
                           "external": before.get("external"), "deployed_regions": before.get("deployed_regions", []),
                           "metadata_status": "pending", "endpoints_status": "pending",
                           "metadata_stale": before.get("external") is not None or bool(before.get("deployed_regions")),
                           "endpoints_stale": before.get("endpoint_count") is not None or bool(before.get("priority_endpoints")),
                           "metadata_checked_at": before.get("metadata_checked_at"),
                           "endpoints_checked_at": before.get("endpoints_checked_at"),
                           "priority_reasons": before.get("priority_reasons", [])}
                    if name in skipped:
                        row.update(status="skipped", error=skipped[name])
                    else:
                        remaining = deadline - asyncio.get_running_loop().time()
                        if remaining <= 0:
                            break
                        try:
                            async with asyncio.timeout(remaining):
                                product = await client.find_product(name)
                                row["product_id"] = product["id"]
                                metadata = product_metadata(product)
                                errors = list(metadata["issues"])
                                if metadata["external_valid"]:
                                    row["external"] = metadata["external"]
                                if metadata["regions_valid"]:
                                    row["deployed_regions"] = metadata["deployed_regions"]
                                row["metadata_status"] = "error" if errors else "checked"
                                row["metadata_stale"] = (
                                    (not metadata["external_valid"] and before.get("external") is not None)
                                    or (not metadata["regions_valid"] and bool(before.get("deployed_regions")))
                                )
                                if not errors:
                                    row["metadata_checked_at"] = datetime.now(timezone.utc).isoformat()
                                try:
                                    endpoints = await client.get_endpoints(row["product_id"])
                                    matched = []
                                    for endpoint in endpoints:
                                        domain = matched_domain(endpoint["host"], client.domains)
                                        if domain:
                                            matched.append(DefectDojoEndpoint(**endpoint, matched_domain=domain).model_dump())
                                    row.update(priority_endpoints=matched, endpoint_count=len(endpoints),
                                               endpoints_status="checked", endpoints_stale=False,
                                               endpoints_checked_at=datetime.now(timezone.utc).isoformat())
                                except (httpx.HTTPError, DefectDojoError, ValueError, KeyError, TypeError, TimeoutError) as exc:
                                    row["endpoints_status"] = "error"
                                    errors.append("endpoints: " + error_reason(exc))
                                row.update(status="error" if errors else "checked", error="; ".join(errors) or None)
                                if not errors:
                                    row["checked_at"] = datetime.now(timezone.utc).isoformat()
                        except DefectDojoProductError as exc:
                            skipped[name] = str(exc)
                            row.update(status="skipped", error=str(exc))
                            logger.warning("DefectDojo request %s: %s; further lookup stopped for this request", key, exc)
                        except (httpx.HTTPError, DefectDojoError, ValueError, KeyError, TypeError, TimeoutError) as exc:
                            row["error"] = error_reason(exc)
                            for source in ["metadata_status", "endpoints_status"]:
                                if row[source] == "pending":
                                    row[source] = "error"
                    # Either independent positive signal raises priority, even if the other check failed.
                    row["priority_reasons"] = (["external"] if row["external"] is True else []) + (
                        ["endpoint_domain"] if row["priority_endpoints"] else [])
                    row["priority"] = "high" if row["priority_reasons"] else "normal"
                    row["stale"] = row["metadata_stale"] or row["endpoints_stale"]
                    if row["status"] == "error":
                        logger.warning("DefectDojo request %s, project %r: %s", key, name, row["error"])
                    results[identity] = row
                    completed += 1
                    await store.update({"defectdojo_endpoints": json.dumps({
                        "status": "pending", "base_url": str(client.http.base_url).rstrip("/"),
                        "revision": alert.revision, "domains": list(client.domains),
                        "projects": list(results.values()), "skipped_projects": skipped,
                        "updated_at": datetime.now(timezone.utc).isoformat(),
                    }, ensure_ascii=False)})
                rows = list(results.values())
                failed = any(row["status"] != "checked" for row in rows)
                retryable = any(row["status"] == "error" for row in rows)
                unfinished = completed < len(projects)
                now = datetime.now(timezone.utc)
                retry_at = now + timedelta(seconds=retry_interval) if retryable or unfinished else None
                result = {"status": "partial" if failed else "pending" if unfinished else "checked",
                          "base_url": str(client.http.base_url).rstrip("/"),
                          "revision": alert.revision, "domains": list(client.domains), "projects": rows,
                          "skipped_projects": skipped, "updated_at": now.isoformat(),
                          "next_retry_at": retry_at.isoformat() if retry_at else None}
                await store.finish_defectdojo({"defectdojo_endpoints": json.dumps(result, ensure_ascii=False)}, retry_at)
                logger.info("DefectDojo endpoint check %s: %s", key, result["status"])
                return not (failed or unfinished)
    except LeaseLost:
        return False
