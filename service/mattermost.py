import logging
import os
from contextlib import asynccontextmanager
import httpx


class MattermostError(Exception):
    pass


def mattermost_enabled() -> bool:
    return bool(os.getenv("MATTERMOST_WEBHOOK_URL", "").strip())


def validate_webhook_url(value: str) -> str:
    try:
        url = httpx.URL(value)
    except httpx.InvalidURL:
        raise MattermostError("Invalid Mattermost webhook URL") from None
    if (
        url.scheme not in {"http", "https"} or not url.host or url.path in {"", "/"}
        or url.username or url.password or url.fragment
    ):
        raise MattermostError("Mattermost webhook must be a full HTTP(S) URL")
    return str(url)


class MattermostClient:
    def __init__(self, http: httpx.AsyncClient, webhook_url: str, channel: str = ""):
        self.http = http
        self.webhook_url = validate_webhook_url(webhook_url)
        self.channel = channel.strip()

    async def post_message(self, text: str) -> None:
        def redact_webhook(record):
            if isinstance(record.args, tuple):
                record.args = tuple(
                    "<mattermost-webhook>" if str(value) == self.webhook_url else value
                    for value in record.args
                )
            return True

        request_logger = logging.getLogger("httpx")
        request_logger.addFilter(redact_webhook)
        payload = {"text": text}
        if self.channel:
            payload["channel"] = self.channel
        try:
            response = await self.http.post(self.webhook_url, json=payload)
        finally:
            request_logger.removeFilter(redact_webhook)
        if response.status_code != 200:
            raise MattermostError(f"Mattermost HTTP {response.status_code}")
        if response.text.strip() != "ok":
            raise MattermostError("Mattermost returned an unexpected acknowledgement")


@asynccontextmanager
async def create_mattermost_client():
    url = os.getenv("MATTERMOST_WEBHOOK_URL", "").strip()
    if not url:
        yield None
        return
    async with httpx.AsyncClient(timeout=10, follow_redirects=False, trust_env=False) as http:
        yield MattermostClient(http, url, os.getenv("MATTERMOST_CHANNEL", ""))
