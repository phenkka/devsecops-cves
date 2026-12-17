import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone
import httpx
from redis.asyncio import Redis
from service.funcs.add_cves import add_cves
from service.codescoring import CodeScoringClient, CodeScoringError
from service.schemas import AlertData, CveList, MattermostDelivery, RequestStatus
from service.storage import RequestStore
from service.funcs.utils.leases import LeaseLost, hold_lease
from service.funcs.utils.cve_records import CveRecordClient, CveRecordError
from service.funcs.find_components import discover_cve, summarize_lookup
from service.funcs.utils.advisories import AdvisoryClients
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
    mattermost_enabled: bool = False,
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
                return await process_claimed_request(
                    redis, codescoring, key, records, advisories, recheck_interval, store,
                    defectdojo_enabled, mattermost_enabled,
                )
    except LeaseLost:
        logger.warning("Request %s retained: lease ownership was lost", key)
        return False

async def process_claimed_request(
    redis: Redis, codescoring: CodeScoringClient, key: str, records: CveRecordClient,
    advisories: AdvisoryClients, recheck_interval: float, store: RequestStore, defectdojo_enabled: bool = False,
    mattermost_enabled: bool = False,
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
    mattermost_at = None
    if defectdojo_enabled:
        enrichment = json.loads(fields.get("defectdojo_endpoints") or "{}")
        if enrichment.get("revision") != revision:
            enrichment.update(status="pending", revision=revision, next_retry_at=None)
            for project in enrichment.get("projects", []):
                project["stale"] = True
            enrichment_fields["defectdojo_endpoints"] = json.dumps(enrichment, ensure_ascii=False)
            defectdojo_at = now
    if mattermost_enabled:
        delivery = MattermostDelivery.model_validate_json(fields["mattermost"]) if fields.get("mattermost") else None
        if delivery is None or delivery.revision != revision:
            delivery = MattermostDelivery(
                status="pending", revision=revision, sent_at=delivery.sent_at if delivery else None,
            )
            enrichment_fields["mattermost"] = delivery.model_dump_json()
            mattermost_at = now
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
    }, next_check, defectdojo_at, mattermost_at)
    logger.info("Request %s ready; alert data retained", key)
    return True
