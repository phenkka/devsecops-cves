import asyncio
from datetime import datetime, timezone
import logging
import math
import os
from uuid import UUID
import httpx
from celery import Task
from kombu.exceptions import OperationalError
from redis.exceptions import RedisError
from service.celery_app import app, interval
from service.codescoring import CodeScoringError, create_codescoring_client
from service.defectdojo import create_defectdojo_client, defectdojo_enabled
from service.funcs.enrich_defectdojo import enrich_request
from service.funcs.process_cves import process_request
from service.funcs.send_mattermost import send_mattermost
from service.mattermost import MattermostError, create_mattermost_client, mattermost_enabled
from service.funcs.utils.advisories import create_advisory_clients
from service.funcs.utils.cve_records import CveRecordError, create_cve_record_client
from service.funcs.utils.leases import hold_lease, LeaseLost
from service.funcs.utils.delivery import DELIVERY_TTL, DELIVERY_GRACE, enqueue_request, maintain_delivery
from service.redis_client import create_redis_client
from service.storage import PENDING_REQUESTS_KEY, DEFECTDOJO_PENDING_KEY, MATTERMOST_PENDING_KEY, requeue_due_requests


logger = logging.getLogger(__name__)


class IncompleteRequest(Exception):
    pass


class RetriedTask(Task):
    autoretry_for = (IncompleteRequest, RedisError, httpx.HTTPError, CodeScoringError,
                     CveRecordError, MattermostError, OperationalError, ValueError, KeyError, TypeError, TimeoutError)
    max_retries = None
    retry_backoff = interval("CELERY_RETRY_INTERVAL", "5")
    retry_backoff_max = 300
    retry_jitter = True

    def _delivery(self, task_id, args, ttl):
        if not args:
            return
        try:
            asyncio.run(maintain_delivery(self.name, args[0], task_id, ttl))
        except (RedisError, OSError):
            logger.warning("Delivery marker for task %s could not be updated; relying on expiry", task_id)

    def before_start(self, task_id, args, kwargs):
        self._delivery(task_id, args, DELIVERY_TTL)

    def retry(self, *args, **kwargs):
        delay = kwargs.get("countdown")
        if delay is None:
            delay = self.default_retry_delay
        self._delivery(self.request.id, self.request.args, math.ceil(delay) + DELIVERY_GRACE)
        return super().retry(*args, **kwargs)

    def after_return(self, status, retval, task_id, args, kwargs, einfo):
        self._delivery(task_id, args, 0)


def request_key(request_id: str) -> str:
    return f"cve:request:{UUID(request_id)}"


async def publish_cve_request(request_id: str, redis) -> None:
    try:
        await enqueue_request(redis, process_cves, request_id)
    except (OperationalError, RedisError, OSError):
        logger.warning("Request %s saved; Celery publication failed, Beat will recover it", request_id)


async def run_cve_request(request_id: str) -> bool:
    key = request_key(request_id)
    redis = create_redis_client()
    try:
        if not await redis.sismember(PENDING_REQUESTS_KEY, key):
            return True
        async with (
            create_codescoring_client(os.environ["CODESCORING_URL"], os.environ["CODESCORING_TOKEN"],
                                     int(os.environ["CODESCORING_POLICY_ID"]), os.environ["CODESCORING_CVE_LIST_PATH"]) as codescoring,
            create_cve_record_client(os.environ["CVE_RECORD_URL"]) as records,
            create_advisory_clients(os.getenv("GITHUB_ADVISORY_URL", "https://api.github.com"),
                                    os.getenv("OSV_URL", "https://api.osv.dev"), os.getenv("GITHUB_TOKEN", "")) as advisories,
        ):
            completed = await process_request(
                redis, codescoring, key, records, advisories,
                float(os.getenv("CVE_RECHECK_INTERVAL", "3600")), defectdojo_enabled(), mattermost_enabled(),
            )
        if completed:
            followups = [(DEFECTDOJO_PENDING_KEY, check_defectdojo, "DefectDojo")]
            if mattermost_enabled():
                followups.append((MATTERMOST_PENDING_KEY, notify_mattermost, "Mattermost"))
            for pending_key, task, name in followups:
                if await redis.zscore(pending_key, key) is not None:
                    try:
                        await enqueue_request(redis, task, request_id)
                    except (OperationalError, RedisError, OSError):
                        logger.warning("Request %s ready; %s publication retained for Beat", request_id, name)
        return completed or not await redis.sismember(PENDING_REQUESTS_KEY, key)
    finally:
        await redis.aclose()


async def run_defectdojo_request(request_id: str) -> float | None:
    key = request_key(request_id)
    redis = create_redis_client()
    try:
        due = await redis.zscore(DEFECTDOJO_PENDING_KEY, key)
        if due is None:
            return None
        now = datetime.now(timezone.utc).timestamp()
        if due > now:
            return due - now
        async with create_defectdojo_client() as client:
            if client is None:
                return None
            retry_interval = interval("DEFECTDOJO_RETRY_INTERVAL", "60")
            await enrich_request(redis, client, key, retry_interval)
        due = await redis.zscore(DEFECTDOJO_PENDING_KEY, key)
        if due is None:
            return None
        return max(retry_interval, due - datetime.now(timezone.utc).timestamp())
    finally:
        await redis.aclose()


async def run_mattermost_request(request_id: str) -> float | None:
    key = request_key(request_id)
    redis = create_redis_client()
    try:
        due = await redis.zscore(MATTERMOST_PENDING_KEY, key)
        if due is None:
            return None
        now = datetime.now(timezone.utc).timestamp()
        if due > now:
            return due - now
        async with create_mattermost_client() as client:
            if client is None:
                return None
            retry_interval = interval("MATTERMOST_RETRY_INTERVAL", "60")
            await send_mattermost(redis, client, key, defectdojo_enabled(), retry_interval)
        due = await redis.zscore(MATTERMOST_PENDING_KEY, key)
        if due is None:
            return None
        return max(retry_interval, due - datetime.now(timezone.utc).timestamp())
    finally:
        await redis.aclose()


async def dispatch_pending_requests() -> int:
    redis = create_redis_client()
    published = 0
    try:
        async with hold_lease(redis, "cve:celery:dispatch:lock") as lease:
            if lease is None:
                return 0
            await requeue_due_requests(redis)
            async for key in redis.sscan_iter(PENDING_REQUESTS_KEY, count=100):
                if await redis.exists(key + ":lock"):
                    continue
                await lease.ensure_owned()
                request_id = str(UUID(key.removeprefix("cve:request:")))
                published += await enqueue_request(redis, process_cves, request_id)
            scheduled = []
            if defectdojo_enabled():
                scheduled.append((DEFECTDOJO_PENDING_KEY, check_defectdojo))
            if mattermost_enabled():
                scheduled.append((MATTERMOST_PENDING_KEY, notify_mattermost))
            for pending_key, task in scheduled:
                due = await redis.zrangebyscore(pending_key, "-inf", datetime.now(timezone.utc).timestamp())
                for key in due:
                    if await redis.exists(key + ":lock"):
                        continue
                    await lease.ensure_owned()
                    request_id = str(UUID(key.removeprefix("cve:request:")))
                    published += await enqueue_request(redis, task, request_id)
        return published
    except LeaseLost:
        return published
    finally:
        await redis.aclose()


@app.task(base=RetriedTask)
def process_cves(request_id: str) -> None:
    if not asyncio.run(run_cve_request(request_id)):
        raise IncompleteRequest("CVE request remains pending")


@app.task(bind=True, base=RetriedTask)
def check_defectdojo(self, request_id: str) -> None:
    delay = asyncio.run(run_defectdojo_request(request_id))
    if delay is not None and delay <= self.retry_backoff_max:
        raise self.retry(countdown=delay)


@app.task(base=RetriedTask)
def dispatch_due_requests() -> None:
    asyncio.run(dispatch_pending_requests())


@app.task(bind=True, base=RetriedTask)
def notify_mattermost(self, request_id: str) -> None:
    delay = asyncio.run(run_mattermost_request(request_id))
    if delay is not None and delay <= self.retry_backoff_max:
        raise self.retry(countdown=delay)
