from collections import deque
from service.mattermost import create_mattermost_client


async def send_mattermost(pending: deque[str]) -> None:
    async with create_mattermost_client() as client:
        if client is None:
            return
        while pending:
            await client.post_message(pending[0])
            pending.popleft()
