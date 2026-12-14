import asyncio
from typing import Any, Coroutine, TypeVar
from fastapi import Request


T = TypeVar("T")


class ClientDisconnected(Exception):
    pass


async def run_until_disconnected(request: Request, operation: Coroutine[Any, Any, T]) -> T:
    # These GET handlers do not read a body, so this is their only receive consumer.
    async def watch_connection() -> None:
        while (await request.receive())["type"] != "http.disconnect":
            pass

    watcher = asyncio.create_task(watch_connection())
    task = asyncio.create_task(operation)
    try:
        done, _ = await asyncio.wait((task, watcher), return_when=asyncio.FIRST_COMPLETED)
        if watcher in done:
            watcher.result()
            raise ClientDisconnected
        return await task
    finally:
        for pending in (task, watcher):
            pending.cancel()
        await asyncio.gather(task, watcher, return_exceptions=True)
