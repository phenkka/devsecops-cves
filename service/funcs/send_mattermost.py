from collections import deque
from datetime import datetime, timezone
from service.mattermost import create_mattermost_client


async def send_mattermost(pending: deque[str], checked_at: datetime) -> None:
    async with create_mattermost_client() as client:
        if client is None:
            return
        while pending:
            sent_at = datetime.now(timezone.utc)
            await client.post_message(
                f"{pending[0]}\n\n_Проверено {checked_at:%d.%m.%Y %H:%M:%S} UTC"
                f" · Отправлено {sent_at:%d.%m.%Y %H:%M:%S} UTC_"
            )
            pending.popleft()
