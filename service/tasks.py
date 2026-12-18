import asyncio
from collections import deque
import logging
import os
import httpx
from kombu.exceptions import OperationalError
from service.celery_app import app, interval
from service.codescoring import CodeScoringError, create_codescoring_client
from service.defectdojo import DefectDojoError, create_defectdojo_client
from service.funcs.add_cves import add_cves
from service.funcs.enrich_defectdojo import enrich_alerts
from service.funcs.find_components import discover_cve
from service.funcs.prepare_alert import prepare_alert
from service.funcs.prepare_mattermost import prepare_mattermost
from service.funcs.send_mattermost import send_mattermost
from service.funcs.utils.advisories import create_advisory_clients
from service.funcs.utils.cve_records import CveRecordError, create_cve_record_client
from service.mattermost import MattermostError, mattermost_enabled
from service.schemas import CveAlertResult, CveList


logger = logging.getLogger(__name__)
POLICY_ERRORS = (httpx.HTTPError, CodeScoringError, TimeoutError)
PUBLISH_ERRORS = (OperationalError, OSError)


def codescoring_client():
    return create_codescoring_client(
        os.environ["CODESCORING_URL"], os.environ["CODESCORING_TOKEN"],
        int(os.environ["CODESCORING_POLICY_ID"]), os.environ["CODESCORING_CVE_LIST_PATH"],
    )


async def update_policy(cves: list[str], save_existing) -> None:
    async with codescoring_client() as client:
        async with asyncio.timeout(30):
            await add_cves(client, cves, save_existing=save_existing)


async def discover_alerts(cves: list[str]) -> list[dict]:
    async with (
        codescoring_client() as client,
        create_cve_record_client(os.environ["CVE_RECORD_URL"]) as records,
        create_advisory_clients(os.getenv("GITHUB_ADVISORY_URL", "https://api.github.com"),
                                os.getenv("OSV_URL", "https://api.osv.dev"), os.getenv("GITHUB_TOKEN", "")) as advisories,
    ):
        codescoring_url = str(client.http.base_url)
        alerts = []
        for cve in cves:
            discovery = await discover_cve(client, records, cve, advisories)
            alerts.append(prepare_alert(cve, discovery, codescoring_url).model_dump(mode="json"))
        return alerts


async def render_alerts(discovered: list[dict]) -> list[str]:
    alerts = [CveAlertResult.model_validate(alert) for alert in discovered]
    async with create_defectdojo_client() as client:
        if client is not None:
            await enrich_alerts(client, alerts)
    return [prepare_mattermost(alert) for alert in alerts]


@app.task(bind=True, max_retries=None)
def process_cves(self, cves: list[str], existing: list[str] | None = None, policy_updated: bool = False) -> None:
    cves = list(dict.fromkeys(CveList(cves=cves).cves))
    request_id = self.request.id

    async def save_existing(values: list[str]) -> None:
        nonlocal existing
        existing = values

    try:
        if not policy_updated:
            asyncio.run(update_policy(cves, save_existing if existing is None else None))
            policy_updated = True
            logger.info("Request %s: CodeScoring policy confirmed", request_id)
        already_present = set(existing or [])
        new_cves = [cve for cve in cves if cve not in already_present]
        if new_cves and mattermost_enabled():
            prepare_notifications.apply_async(args=[request_id, new_cves])
    except (*POLICY_ERRORS, *PUBLISH_ERRORS) as exc:
        raise self.retry(
            exc=exc, args=[cves], kwargs={"existing": existing, "policy_updated": policy_updated},
            countdown=interval("CELERY_RETRY_INTERVAL", "5"),
        )


@app.task(bind=True, max_retries=None)
def prepare_notifications(self, request_id: str, cves: list[str], discovered: list[dict] | None = None) -> None:
    if not mattermost_enabled():
        return
    if discovered is None:
        try:
            discovered = asyncio.run(discover_alerts(cves))
        except (*POLICY_ERRORS, CveRecordError) as exc:
            raise self.retry(exc=exc, countdown=interval("CELERY_RETRY_INTERVAL", "5"))
    try:
        messages = asyncio.run(render_alerts(discovered))
    except (DefectDojoError, httpx.HTTPError, TimeoutError) as exc:
        raise self.retry(
            exc=exc, kwargs={"discovered": discovered}, countdown=interval("DEFECTDOJO_RETRY_INTERVAL", "60"),
        )
    try:
        notify_mattermost.apply_async(args=[request_id, messages])
    except PUBLISH_ERRORS as exc:
        raise self.retry(
            exc=exc, kwargs={"discovered": discovered}, countdown=interval("CELERY_RETRY_INTERVAL", "5"),
        )


@app.task(bind=True, max_retries=None)
def notify_mattermost(self, request_id: str, messages: list[str], _checked_at: str | None = None) -> None:
    pending = deque(messages)
    try:
        asyncio.run(send_mattermost(pending))
    except (MattermostError, httpx.HTTPError) as exc:
        raise self.retry(
            exc=exc, args=[request_id, list(pending)], countdown=interval("MATTERMOST_RETRY_INTERVAL", "60"),
        )
    logger.info("Request %s: Mattermost delivery finished", request_id)
