from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import httpx
from redis.asyncio import Redis
from service.funcs.prepare_alert import format_request_result
from service.funcs.prepare_mattermost import prepare_mattermost
from service.funcs.utils.leases import LeaseLost, hold_lease
from service.mattermost import MattermostClient, MattermostError
from service.schemas import CveRequestResult, MattermostDelivery
from service.storage import MATTERMOST_PENDING_KEY, RequestStore, get_cve_request


logger = logging.getLogger(__name__)


def ready_for_mattermost(result: CveRequestResult, require_defectdojo: bool) -> bool:
    if result.status != "ready" or result.policy_status != "updated" or result.alert is None:
        return False
    if not require_defectdojo:
        return True
    context = result.defectdojo
    return (
        context is not None and context.status != "pending"
        and context.pending_project_count == 0 and context.error_project_count == 0
        and context.next_retry_at is None
    )


async def send_mattermost(
    redis: Redis, client: MattermostClient, key: str,
    require_defectdojo: bool, retry_interval: float = 60,
) -> bool:
    if not 0 < retry_interval <= 86400:
        raise ValueError("Mattermost retry interval must be between 0 and 86400 seconds")
    origin = hashlib.sha256(client.webhook_url.encode()).hexdigest()
    try:
        async with hold_lease(redis, f"{key}:lock") as claim:
            if claim is None:
                return False
            async with hold_lease(redis, f"cve:mattermost:{origin}:lock") as guard:
                if guard is None:
                    return False
                store = RequestStore(claim, guard, key)
                stored = await get_cve_request(redis, key.removeprefix("cve:request:"))
                if stored is None:
                    await store.finish_pending(MATTERMOST_PENDING_KEY, {}, None, missing=True)
                    return True
                result = format_request_result(stored)
                delivery = stored.mattermost or MattermostDelivery(status="pending", revision=max(1, stored.revision))
                delivery.revision = max(1, stored.revision)
                now = datetime.now(timezone.utc)
                retry_at = now + timedelta(seconds=retry_interval)
                if not ready_for_mattermost(result, require_defectdojo):
                    delivery.status = "waiting_data"
                    delivery.next_retry_at = retry_at
                    await store.finish_pending(
                        MATTERMOST_PENDING_KEY, {"mattermost": delivery.model_dump_json()}, retry_at,
                    )
                    return False
                text = prepare_mattermost(result)
                fingerprint_data = text
                if client.channel:
                    fingerprint_data = json.dumps(
                        {"channel": client.channel, "text": text}, ensure_ascii=False, sort_keys=True,
                    )
                fingerprint = hashlib.sha256(fingerprint_data.encode()).hexdigest()
                previous = await redis.hget(key, "mattermost_message_hash")
                if previous != fingerprint or delivery.sent_at is None:
                    delivery.attempts += 1
                    delivery.status = "pending"
                    delivery.last_error = None
                    delivery.next_retry_at = None
                    await store.update({"mattermost": delivery.model_dump_json()})
                    await store.ensure_owned()
                    try:
                        await client.post_message(text)
                    except (httpx.HTTPError, MattermostError) as exc:
                        delivery.status = "error"
                        delivery.last_error = str(exc) if isinstance(exc, MattermostError) else type(exc).__name__
                        delivery.next_retry_at = retry_at
                        await store.finish_pending(
                            MATTERMOST_PENDING_KEY, {"mattermost": delivery.model_dump_json()}, retry_at,
                        )
                        logger.warning("Mattermost request %s delivery failed: %s", key, delivery.last_error)
                        return False
                    delivery.sent_at = datetime.now(timezone.utc)
                delivery.status = "sent"
                delivery.last_error = None
                delivery.next_retry_at = None
                await store.finish_pending(
                    MATTERMOST_PENDING_KEY,
                    {"mattermost": delivery.model_dump_json(), "mattermost_message_hash": fingerprint}, None,
                )
                logger.info("Mattermost request %s sent at revision %s", key, delivery.revision)
                return True
    except LeaseLost:
        logger.warning("Mattermost request %s retained after lease loss", key)
        return False
