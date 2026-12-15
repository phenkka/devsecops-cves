import asyncio
from copy import deepcopy
from datetime import datetime, timezone
import json
import re
import httpx
from packageurl import PackageURL
from service.codescoring import CodeScoringClient, CodeScoringError
from service.funcs.utils.cve_records import CveRecordClient, CveRecordError
from service.funcs.utils.advisories import AdvisoryClients
from service.funcs.utils.advisory_matching import advisory_coordinates, github_affected, osv_affected
from service.funcs.utils.purl_matching import (
    UnsupportedPackage, affected_status, package_coordinates, same_package, versioned_purl,
)


def severity_label(value) -> str | None:
    if isinstance(value, dict):
        value = value.get("pk")
    if not isinstance(value, str):
        return None
    return {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "MODERATE": "Medium",
            "LOW": "Low", "INFO": "Info", "INFORMATIONAL": "Info"}.get(value.upper())


def codescoring_severity(vulnerability: dict) -> str | None:
    for version in (4, 3, 2):
        severity = severity_label(vulnerability.get(f"cvss{version}_severity"))
        if severity:
            return severity
    return None


def finding_location(item: dict) -> dict:
    return {
        "files": item.get("files"),
        "relation": item.get("relation"),
        "environments": item.get("envs", []),
        "parents": item.get("parents"),
        "requirement": item.get("requirement"),
        "match_type": item.get("match_type"),
    }


def normalize_finding(item: dict, source: str = "codescoring_cve") -> dict:
    dependency = item.get("dependency")
    project = item.get("project")
    if not isinstance(dependency, dict) or not isinstance(project, dict):
        raise CodeScoringError("Finding must contain a dependency and a project")
    if (
        type(dependency.get("pk")) is not int
        or not isinstance(dependency.get("name"), str)
        or not isinstance(dependency.get("version"), str)
        or type(project.get("pk")) is not int
        or not isinstance(project.get("name"), str)
        or type(project.get("version_pk")) is not int
        or not isinstance(project.get("version_name"), str)
    ):
        raise CodeScoringError("Finding has invalid package or project identifiers")
    files = item.get("files")
    envs = item.get("envs", [])
    if (
        (files is not None and (not isinstance(files, list) or not all(isinstance(f, dict) for f in files)))
        or not isinstance(envs, list)
        or not all(isinstance(env, str) for env in envs)
    ):
        raise CodeScoringError("Finding has invalid files or environments")
    return {
        "dependency": dependency,
        "project": project,
        "files": files,
        "relation": item.get("relation"),
        "envs": envs,
        "sources": [source],
        "locations": [finding_location(item)],
        "evidence": [{
            "source": source,
            "fixed_version": item.get("fixed_version"),
            "severity": codescoring_severity(item.get("vulnerability") or {}),
            "reachable": item.get("reachable"),
            "triage_status": item.get("triage_status"),
            "reachability_status": item.get("reachability_status"),
        }],
    }


async def find_projects_by_purl(client: CodeScoringClient, purl: str, source: str) -> list[dict]:
    matches = []
    for package in await client.find_package_by_purl(purl):
        if type(package.get("pk")) is not int:
            raise CodeScoringError("Catalog package has no numeric identifier")
        for occurrence in await client.find_package_occurrences(package["pk"]):
            finding = normalize_finding({
                **occurrence, "dependency": package,
                "envs": [occurrence["env"]] if occurrence.get("env") else [],
            }, source=source)
            finding["purl"] = purl
            matches.append(finding)
    return matches


async def discover_from_cna(client: CodeScoringClient, records: CveRecordClient, cve: str) -> dict:
    record = await records.get_record(cve)
    if record is None:
        return {"status": "not_found", "matches": [], "issues": ["CVE record not found"]}
    if record["cveMetadata"]["state"] != "PUBLISHED":
        return {"status": "unresolved", "matches": [], "issues": ["CVE record is not published"]}
    matches, issues = [], []
    seen_purls = set()
    products = record["containers"]["cna"]["affected"]
    for product in products:
        try:
            base = package_coordinates(product)
        except UnsupportedPackage as exc:
            issues.append(str(exc))
            continue
        for package in await client.find_packages(base.name):
            try:
                installed = PackageURL.from_string(package["purl"])
            except (KeyError, TypeError, ValueError) as exc:
                raise CodeScoringError("Catalog package has no valid PURL") from exc
            if not same_package(base, installed):
                continue
            version = package.get("version")
            if not isinstance(version, str):
                raise CodeScoringError("Catalog version must be a string")
            if not version or not installed.version or installed.version != version:
                issues.append(f"Cannot determine the installed version for {installed}")
                continue
            state = affected_status(product, version)
            if state == "unknown":
                issues.append(f"Cannot determine affected status for {installed}")
                continue
            if state != "affected":
                continue
            purl = versioned_purl(base, installed, version)
            if purl in seen_purls:
                continue
            seen_purls.add(purl)
            for finding in await find_projects_by_purl(client, purl, "cve_cna_purl"):
                constraints = {name: product[name] for name in (
                    "platforms", "modules", "programFiles", "programRoutines",
                ) if product.get(name)}
                metrics = record["containers"]["cna"].get("metrics", [])
                severities = [severity_label(value.get("baseSeverity"))
                              for metric in metrics if isinstance(metric, dict)
                              for name, value in metric.items()
                              if name in {"cvssV4_0", "cvssV3_1", "cvssV3_0"} and isinstance(value, dict)]
                known = [value for value in severities if value]
                finding["evidence"][0]["severity"] = min(known, key=["Critical", "High", "Medium", "Low", "Info"].index) if known else None
                finding["evidence"][0]["conditions"] = constraints
                finding["evidence"][0]["version_rules"] = product.get("versions", [])
                if constraints:
                    issues.append(f"Additional applicability conditions require review for {purl}")
                matches.append(finding)
    status = "partial" if issues else ("found" if matches else "not_found")
    if issues and not matches:
        status = "unresolved"
    aliases = []
    for reference in record["containers"]["cna"].get("references", []):
        url = reference.get("url", "") if isinstance(reference, dict) else ""
        match = re.fullmatch(r"https://github.com/advisories/(GHSA-[a-z0-9-]+)/?", url) if isinstance(url, str) else None
        if match:
            aliases.append(match[1])
    return {"status": status, "matches": matches,
            "issues": list(dict.fromkeys(issues)), "advisory_ids": list(dict.fromkeys(aliases))}


def merge_findings(findings: list[dict]) -> list[dict]:
    merged = {}
    for item in findings:
        key = (item["dependency"]["pk"], item["project"]["pk"], item["project"]["version_pk"])
        if key not in merged:
            merged[key] = deepcopy(item)
            merged[key].setdefault("locations", [finding_location(item)])
            continue
        previous = merged[key]
        locations = item.get("locations", [finding_location(item)])
        previous["locations"] = list({json.dumps(value, sort_keys=True): value
                                      for value in [*previous["locations"], *locations]}.values())
        for field in ["sources", "envs", "evidence", "files"]:
            entries = [*(previous.get(field) or []), *(item.get(field) or [])]
            previous[field] = list({json.dumps(value, sort_keys=True): value for value in entries}.values())
        if item.get("purl"):
            previous["purl"] = item["purl"]
    return list(merged.values())


async def match_advisory_packages(client: CodeScoringClient, rows: list[dict], source: str) -> dict:
    matches, issues, advisory_ids = [], [], []
    for record in rows:
        identifier = record["ghsa_id"] if source == "github" else record["id"]
        advisory_ids.append(identifier)
        if record.get("withdrawn_at" if source == "github" else "withdrawn"):
            issues.append(f"Withdrawn advisory: {identifier}")
            continue
        affected_rows = record["vulnerabilities"] if source == "github" else record["affected"]
        for affected in affected_rows:
            if not isinstance(affected, dict):
                raise ValueError("Invalid affected package")
            try:
                base = advisory_coordinates(affected.get("package"))
            except UnsupportedPackage as exc:
                issues.append(str(exc))
                continue
            for package in await client.find_packages(base.name):
                try:
                    installed = PackageURL.from_string(package["purl"])
                except (KeyError, TypeError, ValueError) as exc:
                    raise CodeScoringError("Catalog package has no valid PURL") from exc
                if not same_package(base, installed):
                    continue
                version = package.get("version")
                if not isinstance(version, str) or not version or installed.version != version:
                    issues.append(f"Cannot determine the installed version for {installed}")
                    continue
                state = (github_affected(affected.get("vulnerable_version_range"), version, base.type)
                         if source == "github" else osv_affected(affected, version, base.type))
                if state == "unknown":
                    issues.append(f"Cannot determine affected status for {installed} from {identifier}")
                    continue
                if state != "affected":
                    continue
                purl = versioned_purl(base, installed, version)
                for finding in await find_projects_by_purl(client, purl, f"{source}_purl"):
                    metadata = record.get("database_specific")
                    reported = record.get("severity") if source == "github" else metadata.get("severity") if isinstance(metadata, dict) else None
                    finding["evidence"][0].update(
                        severity=severity_label(reported), advisory_id=identifier,
                        version_rules=affected.get("vulnerable_version_range") if source == "github" else {
                            "ranges": affected.get("ranges", []), "versions": affected.get("versions", []),
                        },
                    )
                    matches.append(finding)
    status = "partial" if issues and matches else "unresolved" if issues else "found" if matches else "not_found"
    return {"status": status, "matches": merge_findings(matches),
            "issues": list(dict.fromkeys(issues)), "advisory_ids": list(dict.fromkeys(advisory_ids))}


def summarize_lookup(result: dict) -> str:
    matches = result.get("matches", [])
    uncertain = any(source.get("status") in {"error", "unresolved", "partial"} for name, source in result.items()
                    if name in {"codescoring", "cve_cna", "github", "osv"})
    if matches:
        return "partial" if uncertain else "confirmed"
    return "unconfirmed"


async def discover_cve(
    client: CodeScoringClient, records: CveRecordClient, cve: str,
    advisories: AdvisoryClients, previous: dict | None = None,
) -> dict:
    previous = previous or {}
    result = {}
    async def attempt(name, operation):
        try:
            async with asyncio.timeout(25):
                source = await operation()
        except (httpx.HTTPError, CveRecordError, CodeScoringError, ValueError, KeyError, TypeError, TimeoutError) as exc:
            old = previous.get(name, {})
            source = {"status": "error", "matches": deepcopy(old.get("matches", [])),
                      "issues": [f"HTTP {exc.response.status_code}" if isinstance(exc, httpx.HTTPStatusError) else type(exc).__name__],
                      "stale": bool(old.get("matches")),
                      "advisory_ids": old.get("advisory_ids", [])}
            last_success = old.get("last_success_at")
            if not last_success and old.get("status") != "error":
                last_success = old.get("checked_at")
            if last_success:
                source["last_success_at"] = last_success
        source["checked_at"] = datetime.now(timezone.utc).isoformat()
        if source["status"] != "error":
            source["last_success_at"] = source["checked_at"]
        result[name] = source

    async def direct():
        rows = await client.find_vulnerable_dependencies(cve)
        matches = [normalize_finding(row) for row in rows]
        packages, issues = {}, []
        for finding in matches:
            dependency = finding["dependency"]
            dependency_id = dependency["pk"]
            if dependency_id not in packages:
                try:
                    package = await client.get_dependency(dependency_id)
                    if package.get("name") != dependency["name"] or package.get("version") != dependency["version"]:
                        raise CodeScoringError("Dependency details do not match the finding")
                    purl = package.get("purl")
                    if not isinstance(purl, str) or not purl:
                        raise CodeScoringError("Dependency has no PURL")
                    parsed = PackageURL.from_string(purl)
                    if parsed.version != dependency["version"]:
                        raise CodeScoringError("Dependency PURL version does not match the finding")
                    packages[dependency_id] = package
                except (httpx.HTTPError, CodeScoringError, ValueError, TypeError) as exc:
                    packages[dependency_id] = None
                    reason = f"HTTP {exc.response.status_code}" if isinstance(exc, httpx.HTTPStatusError) else type(exc).__name__
                    issues.append(f"Cannot read PURL for dependency {dependency_id}: {reason}")
            package = packages[dependency_id]
            if package is not None:
                finding["purl"] = package["purl"]
                finding["dependency"] = {**dependency, "purl": package["purl"],
                                         "language": package.get("language", dependency.get("language"))}
        return {"status": "partial" if issues else "found" if matches else "not_found",
                "matches": matches, "issues": issues}
    async def github():
        rows = await advisories.github_advisories(cve)
        return await match_advisory_packages(client, rows, "github")
    async def osv():
        aliases = [alias for name in ("cve_cna", "github")
                   for alias in result[name].get("advisory_ids", []) if alias.startswith("GHSA-")]
        rows = await advisories.osv_records(cve, aliases)
        return await match_advisory_packages(client, rows, "osv")

    await attempt("codescoring", direct)
    await attempt("cve_cna", lambda: discover_from_cna(client, records, cve))
    await attempt("github", github)
    await attempt("osv", osv)
    result["matches"] = merge_findings([row for source in result.values() for row in source["matches"]])
    result["lookup_status"] = summarize_lookup(result)
    result["needs_recheck"] = result["lookup_status"] != "confirmed"
    return result
