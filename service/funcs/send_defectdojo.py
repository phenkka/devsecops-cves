import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import httpx
from redis.asyncio import Redis
from service.defectdojo import DefectDojoClient, DefectDojoError, DefectDojoProductError
from service.funcs.prepare_alert import format_match
from service.funcs.utils.leases import LeaseLost, hold_lease
from service.schemas import AlertData
from service.storage import RequestStore


logger = logging.getLogger(__name__)

SEVERITIES = {"Critical": "S0", "High": "S1", "Medium": "S2", "Low": "S3", "Info": "S4"}

def finding_groups(alert: AlertData) -> dict[tuple, list[dict]]:
    groups = {}
    for row in alert.cves:
        for finding in row.matches:
            key = (row.cve, finding["project"]["pk"], finding["dependency"]["pk"])
            groups.setdefault(key, []).append({
                **finding, "lookup_status": row.lookup_status,
                "source_states": {name: {"status": source.status, "stale": source.stale, "issues": source.issues}
                                  for name, source in row.sources.items()},
            })
    return groups

def finding_severity(matches: list[dict]) -> str:
    severities = {entry.get("severity") for match in matches for entry in match.get("evidence", [])} & SEVERITIES.keys()
    if not severities:
        raise DefectDojoError("Severity is unknown; no finding was created")
    return min(severities, key=lambda value: list(SEVERITIES).index(value))


def finding_body(cve: str, matches: list[dict], namespace: str, test_id: int) -> dict:
    first = matches[0]
    component = format_match(first).component
    severity = finding_severity(matches)
    identity = [namespace.rstrip("/"), test_id, first["project"]["pk"], first["dependency"]["pk"], cve]
    unique_id = "cve-service:" + hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()
    formatted = [format_match(match) for match in matches]
    details = [{"project": value.project.model_dump(), "component": value.component.model_dump(),
                "locations": [location.model_dump() for location in value.locations],
                "sources": match.get("sources", []), "lookup_status": match.get("lookup_status"),
                "source_states": match.get("source_states", {}),
                "applicability_conditions": [condition.model_dump() for condition in value.applicability_conditions]}
               for match, value in zip(matches, formatted)]
    fixes = list(dict.fromkeys(version for value in formatted for version in value.fixed_versions))
    paths = list(dict.fromkeys(file.path for value in formatted for location in value.locations for file in location.files or []))
    file_path = "\n".join(paths)
    return {
        "file_path": file_path if file_path and len(file_path) <= 4000 else None,
        "title": f"{cve}: {component.name}@{component.version or 'unknown'}"[:511],
        "description": f"CVE Service finding. Package presence is not proof of exploitability.\n"
                       f"PURL: {component.purl or 'unknown'}\n"
                       f"CodeScoring locations and applicability:\n{json.dumps(details, ensure_ascii=False, indent=2)}",
        "severity": severity, "numerical_severity": SEVERITIES[severity],
        "vulnerability_ids": [{"vulnerability_id": cve}], "vuln_id_from_tool": cve,
        "unique_id_from_tool": unique_id,
        "component_name": component.name, "component_version": component.version,
        "mitigation": "Reported fixed versions: " + ", ".join(fixes) if fixes else "Fixed version is not known to CVE Service.",
        "references": f"https://www.cve.org/CVERecord?id={cve}",
    }


async def deliver_request(
    redis: Redis, client: DefectDojoClient, key: str, namespace: str, retry_interval: float = 60,
) -> bool:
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
                previous = json.loads(fields.get("defectdojo") or "{}")
                old = {row["identity"]: row for row in previous.get("findings", []) if row.get("identity")}
                skipped_projects = dict(previous.get("skipped_projects", {}))
                groups = finding_groups(alert)
                identities = {f"{cve}:{project}:{dependency}" for cve, project, dependency in groups}
                results = {identity: value for identity, value in old.items() if identity in identities}
                targets, contexts, completed = {}, {}, 0
                deadline = asyncio.get_running_loop().time() + 30

                for (cve, project_id, dependency_id), matches in groups.items():
                    identity = f"{cve}:{project_id}:{dependency_id}"
                    row = {"identity": identity, "cve": cve, "project_id": project_id,
                           "dependency_id": dependency_id, "test_id": None,
                           "finding_id": old.get(identity, {}).get("finding_id"), "status": "error", "error": None}
                    try:
                        names = {match["project"].get("name") for match in matches}
                        if len(names) != 1 or not isinstance(next(iter(names)), str):
                            raise DefectDojoError("CodeScoring project name is missing or inconsistent")
                        project_name = next(iter(names))
                        row["project_name"] = project_name
                        if project_name in skipped_projects:
                            row.update(status="skipped", error=skipped_projects[project_name])
                        else:
                            finding_severity(matches)
                        remaining = deadline - asyncio.get_running_loop().time()
                        if remaining <= 0 and row["status"] != "skipped":
                            break
                        if row["status"] != "skipped":
                            async with asyncio.timeout(remaining):
                                if project_name not in targets:
                                    targets[project_name] = await client.resolve_target(project_name, store.ensure_owned)
                                target = targets[project_name]
                                row["test_id"] = target.test_id
                                cache_key = (target.test_id, target.engagement_id, target.product_id)
                                if cache_key not in contexts:
                                    contexts[cache_key] = await client.validate_target(target, project_name)
                                body = finding_body(cve, matches, namespace, target.test_id)
                                digest = hashlib.sha256(json.dumps([cache_key, body], sort_keys=True).encode()).hexdigest()
                                before = old.get(identity, {})
                                if before.get("status") == "synced" and before.get("body_hash") == digest:
                                    row.update(finding_id=before["finding_id"], body_hash=digest, status="synced")
                                else:
                                    row["finding_id"] = await client.upsert_finding(target, body, contexts[cache_key], store.ensure_owned)
                                    row.update(body_hash=digest, status="synced")
                    except DefectDojoProductError as exc:
                        skipped_projects[project_name] = str(exc)
                        row.update(status="skipped", error=str(exc))
                        logger.warning(
                            "DefectDojo delivery %s: Product lookup failed for project %r; "
                            "automatic delivery stopped for this request: %s", key, project_name, exc,
                        )
                    except (httpx.HTTPError, DefectDojoError, ValueError, KeyError, TypeError, TimeoutError) as exc:
                        row["error"] = (f"DefectDojo HTTP {exc.response.status_code}" if isinstance(exc, httpx.HTTPStatusError)
                                        else str(exc) if isinstance(exc, DefectDojoError) else type(exc).__name__)
                    if row["error"] and row["status"] != "skipped":
                        logger.warning("DefectDojo delivery %s, project %s: %s", key, project_id, row["error"])
                    results[identity] = row
                    completed += 1
                    # Checkpoint each card. A retry searches the deterministic ID after an ambiguous POST.
                    await store.update({"defectdojo": json.dumps({
                        "status": "pending", "revision": alert.revision, "findings": list(results.values()),
                        "skipped_projects": skipped_projects,
                        "updated_at": datetime.now(timezone.utc).isoformat(),
                    }, ensure_ascii=False)})

                # A later group can establish that a project cannot be routed at all.
                for row in results.values():
                    if row.get("project_name") in skipped_projects:
                        row.update(status="skipped", error=skipped_projects[row["project_name"]])
                failed = any(row["status"] in {"error", "skipped"} for row in results.values())
                retryable = any(row["status"] == "error" for row in results.values())
                unfinished = completed < len(groups)
                now = datetime.now(timezone.utc)
                retry_at = now + timedelta(seconds=retry_interval) if retryable or unfinished else None
                delivery = {"status": "partial" if failed else "pending" if unfinished else "synced", "revision": alert.revision,
                            "findings": list(results.values()), "skipped_projects": skipped_projects, "updated_at": now.isoformat(),
                            "next_retry_at": retry_at.isoformat() if retry_at else None}
                await store.finish_defectdojo({"defectdojo": json.dumps(delivery, ensure_ascii=False)}, retry_at)
                logger.info("DefectDojo delivery %s: %s", key, delivery["status"])
                return not (failed or unfinished)
    except LeaseLost:
        return False
