import asyncio
from contextlib import asynccontextmanager, suppress
import logging
from uuid import uuid4
from redis.asyncio import Redis
from redis.exceptions import RedisError


logger = logging.getLogger(__name__)

class LeaseLost(RuntimeError):
    pass

class RedisLease:
    def __init__(self, redis: Redis, name: str, ttl: float):
        self.redis = redis
        self.name = name
        self.token = uuid4().hex
        self.lock = redis.lock(name, timeout=ttl, thread_local=False)
        self.lost = False

    async def ensure_owned(self) -> None:
        if self.lost or not await self.lock.owned():
            raise LeaseLost("Redis lease ownership was lost")

@asynccontextmanager
async def hold_lease(redis: Redis, name: str, ttl: float = 180):
    if not ttl > 0:
        raise ValueError("Lease TTL must be positive")
    lease = RedisLease(redis, name, ttl)
    if not await lease.lock.acquire(blocking=False, token=lease.token):
        yield None
        return
    owner = asyncio.current_task()

    async def renew():
        try:
            while True:
                await asyncio.sleep(ttl / 3)
                if not await lease.lock.reacquire():
                    raise LeaseLost("Redis lease renewal failed")
        except (RedisError, LeaseLost):
            lease.lost = True
            logger.warning("Lease %s lost; stopping its worker task", name)
            owner.cancel()

    renewal = asyncio.create_task(renew())
    try:
        try:
            yield lease
        except asyncio.CancelledError:
            if lease.lost:
                owner.uncancel()
                if not owner.cancelling():
                    raise LeaseLost("Redis lease renewal failed") from None
            raise
    finally:
        renewal.cancel()
        with suppress(asyncio.CancelledError):
            await renewal
        try:
            await lease.lock.release()
        except RedisError:
            # Token-checked release cannot delete a lock held by another worker.
            # On Redis failure the TTL provides eventual recovery.
            logger.warning("Lease %s could not be released; relying on expiry", name)
