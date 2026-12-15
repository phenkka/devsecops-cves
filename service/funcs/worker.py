import asyncio
import json
import logging
import os
from datetime import datetime, timedelta, timezone
import httpx
from redis.asyncio import Redis
from redis.exceptions import RedisError
from service.funcs.add_cves import add_cves
from service.defectdojo import create_defectdojo_client
from service.funcs.enrich_defectdojo import enrich_request
from service.codescoring import CodeScoringClient, CodeScoringError, create_codescoring_client
from service.redis_client import create_redis_client
from service.schemas import AlertData, CveList, RequestStatus
from service.storage import DEFECTDOJO_PENDING_KEY, PENDING_REQUESTS_KEY, RequestStore, requeue_due_requests
from service.funcs.utils.leases import LeaseLost, hold_lease
from service.funcs.utils.cve_records import CveRecordClient, CveRecordError, create_cve_record_client
from service.funcs.find_components import discover_cve, summarize_lookup
from service.funcs.utils.advisories import AdvisoryClients, create_advisory_clients
from service.funcs.prepare_alert import prepare_alert


logger = logging.getLogger(__name__)

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()

async def set_status(store: RequestStore, status: RequestStatus, **fields: str) -> None:
    await store.update({
        "status": status, "updated_at": utc_now(), "last_error": "", "failed_stage": "", **fields,
    })

async def process_request(
    redis: Redis, codescoring: CodeScoringClient, key: str, records: CveRecordClient,
    advisories: AdvisoryClients, recheck_interval: float = 3600, defectdojo_enabled: bool = False,
) -> bool:
    if not 0 < recheck_interval <= 2592000:
        raise ValueError("Recheck interval must be between 0 and 2592000 seconds")
    try:
        async with hold_lease(redis, f"{key}:lock") as claim:
            if claim is None:
                return False
            async with hold_lease(redis, f"cve:policy:{codescoring.policy_id}:lock") as policy:
                if policy is None:
                    return False
                store = RequestStore(claim, policy, key)
                return await process_claimed_request(redis, codescoring, key, records, advisories, recheck_interval, store, defectdojo_enabled)
    except LeaseLost:
        logger.warning("Request %s retained: lease ownership was lost", key)
        return False

async def process_claimed_request(
    redis: Redis, codescoring: CodeScoringClient, key: str, records: CveRecordClient,
    advisories: AdvisoryClients, recheck_interval: float, store: RequestStore, defectdojo_enabled: bool = False,
) -> bool:
    fields = await redis.hgetall(key)
    if not fields:
        await store.acknowledge(missing=True)
        return False
    status = RequestStatus(fields["status"])
    rechecking = fields.get("recheck_requested") == "1"
    if status == RequestStatus.READY and not rechecking:
        await store.acknowledge()
        return True
    cves = list(dict.fromkeys(CveList(cves=json.loads(fields["cves"])).cves))
    discovery = json.loads(fields.get("discovery", "{}"))
    if not isinstance(discovery, dict):
        raise ValueError("Stored discovery results must be an object")
    policy_done = fields.get("policy_status") == "updated" or status in {
        RequestStatus.POLICY_UPDATED, RequestStatus.PREPARING_ALERT, RequestStatus.READY,
    }
    done = set(json.loads(fields.get("recheck_done") or "[]"))
    failure_stage = "policy"
    retry_status = RequestStatus.ENRICHED if all(cve in discovery for cve in cves) else RequestStatus.PENDING
    try:
        await store.ensure_owned()
        if not policy_done:
            await set_status(store, RequestStatus.UPDATING_POLICY)
            async with asyncio.timeout(30):
                await add_cves(codescoring, cves, ensure_owned=store.ensure_owned)
            await store.ensure_owned()
            await set_status(store, RequestStatus.POLICY_UPDATED,
                             policy_id=str(codescoring.policy_id), policy_status="updated")
            fields["policy_id"] = str(codescoring.policy_id)

        failure_stage = "discovery"
        retry_status = RequestStatus.POLICY_UPDATED
        await set_status(store, RequestStatus.PROCESSING)
        async with asyncio.timeout(120):
            for cve in cves:
                old = discovery.get(cve)
                if old is not None and (
                    not rechecking or cve in done
                    or not old.get("needs_recheck", summarize_lookup(old) != "confirmed")
                ):
                    continue
                result = await discover_cve(codescoring, records, cve, advisories, previous=old)
                await store.ensure_owned()
                discovery[cve] = result
                done.add(cve)
                await store.update({
                    "discovery": json.dumps(discovery, ensure_ascii=False),
                    "recheck_done": json.dumps(sorted(done)),
                    "updated_at": utc_now(),
                })
        await store.ensure_owned()
        await set_status(store, RequestStatus.ENRICHED)
        failure_stage = "alert"
        await set_status(store, RequestStatus.PREPARING_ALERT)
        revision = int(fields.get("revision", "0")) + 1
        alert = prepare_alert(
            fields["id"], cves, discovery,
            int(fields.get("policy_id", codescoring.policy_id)), revision,
        )
        if fields.get("alert"):
            previous_alert = AlertData.model_validate_json(fields["alert"])
            content = [previous_alert.model_dump(mode="json"), alert.model_dump(mode="json")]
            for snapshot in content:
                snapshot.pop("revision")
                for row in snapshot["cves"]:
                    for source in row["sources"].values():
                        source.pop("checked_at", None)
                        source.pop("last_success_at", None)
            if content[0] == content[1]:
                revision = previous_alert.revision
                alert.revision = revision
    except (httpx.HTTPError, CodeScoringError, CveRecordError, ValueError, KeyError, TypeError, TimeoutError) as exc:
        await set_status(
            store, retry_status,
            last_error=type(exc).__name__, failed_stage=failure_stage,
        )
        logger.warning("Request %s retained at %s: %s", key, failure_stage, type(exc).__name__)
        return False

    await store.ensure_owned()
    now = datetime.now(timezone.utc)
    completed_at = now.isoformat()
    states = [row.lookup_status for row in alert.cves]
    lookup_status = "confirmed" if all(state == "confirmed" for state in states) else (
        "unconfirmed" if all(state == "unconfirmed" for state in states) else "partial"
    )
    needs_recheck = any(discovery[cve].get("needs_recheck", summarize_lookup(discovery[cve]) != "confirmed")
                        for cve in cves)
    next_check = now + timedelta(seconds=recheck_interval) if needs_recheck else None
    enrichment_fields = {}
    defectdojo_at = None
    if defectdojo_enabled:
        enrichment = json.loads(fields.get("defectdojo_endpoints") or "{}")
        if enrichment.get("revision") != revision:
            enrichment.update(status="pending", revision=revision, next_retry_at=None)
            for project in enrichment.get("projects", []):
                project["stale"] = True
            enrichment_fields["defectdojo_endpoints"] = json.dumps(enrichment, ensure_ascii=False)
            defectdojo_at = now
    await store.complete({
        "status": RequestStatus.READY,
        "alert": alert.model_dump_json(),
        "completed_at": completed_at,
        "updated_at": completed_at,
        "last_error": "",
        "failed_stage": "",
        "policy_status": "updated",
        "lookup_status": lookup_status,
        "revision": str(revision),
        "next_check_at": next_check.isoformat() if next_check else "",
        "recheck_requested": "0",
        **enrichment_fields,
    }, next_check, defectdojo_at)
    logger.info("Request %s ready; alert data retained", key)
    return True

async def run_worker() -> None:
    url = os.environ["CODESCORING_URL"]
    token = os.environ["CODESCORING_TOKEN"]
    records_url = os.environ["CVE_RECORD_URL"]
    policy_id = int(os.environ["CODESCORING_POLICY_ID"])
    cve_list_path = os.environ["CODESCORING_CVE_LIST_PATH"]
    interval = float(os.getenv("WORKER_POLL_INTERVAL", "5"))
    recheck_interval = float(os.getenv("CVE_RECHECK_INTERVAL", "3600"))
    dojo_retry = float(os.getenv("DEFECTDOJO_RETRY_INTERVAL", "60"))
    if not 0 < dojo_retry <= 86400:
        raise ValueError("DefectDojo retry interval must be between 0 and 86400 seconds")
    if not 0 < recheck_interval <= 2592000:
        raise ValueError("Recheck interval must be between 0 and 2592000 seconds")
    if not 0 < interval <= 3600:
        raise ValueError("Worker poll interval must be between 0 and 3600 seconds")

    async with (
        create_defectdojo_client() as defectdojo,
        create_codescoring_client(url, token, policy_id, cve_list_path) as codescoring,
        create_cve_record_client(records_url) as records,
        create_advisory_clients(
            os.getenv("GITHUB_ADVISORY_URL", "https://api.github.com"),
            os.getenv("OSV_URL", "https://api.osv.dev"),
            os.getenv("GITHUB_TOKEN", ""),
        ) as advisories,
    ):
        redis = create_redis_client()
        try:
            logger.info("Worker started, policy %s", policy_id)
            while True:
                try:
                    await requeue_due_requests(redis)
                    async for key in redis.sscan_iter(PENDING_REQUESTS_KEY, count=100):
                        try:
                            await process_request(redis, codescoring, key, records, advisories, recheck_interval, defectdojo is not None)
                        except (RedisError, httpx.HTTPError, CodeScoringError, CveRecordError, ValueError, KeyError, TypeError) as exc:
                            logger.warning("Request %s retained: %s", key, type(exc).__name__)
                    if defectdojo is not None:
                        due = await redis.zrangebyscore(DEFECTDOJO_PENDING_KEY, "-inf", datetime.now(timezone.utc).timestamp(), start=0, num=1)
                        for key in due:
                            try:
                                await enrich_request(redis, defectdojo, key, dojo_retry)
                            except (RedisError, ValueError, KeyError, TypeError) as exc:
                                logger.warning("DefectDojo request %s retained: %s", key, type(exc).__name__)
                except RedisError as exc:
                    logger.warning("Redis unavailable: %s", type(exc).__name__)
                await asyncio.sleep(interval)
        finally:
            await redis.aclose()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    asyncio.run(run_worker())
