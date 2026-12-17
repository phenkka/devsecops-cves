import asyncio
from contextlib import suppress
from uuid import UUID, uuid4
from redis.exceptions import RedisError
from service.redis_client import create_redis_client


DELIVERY_TTL = 180
DELIVERY_GRACE = 15
UPDATE_DELIVERY = """
local owner = redis.call('GET', KEYS[1])
if owner and owner ~= ARGV[1] then return 0 end
if ARGV[2] == '0' then
    return redis.call('DEL', KEYS[1])
end
redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
return 1
"""


def delivery_key(task_name: str, request_id: str) -> str:
    return f"cve:delivery:{task_name}:{UUID(request_id)}"


async def enqueue_request(redis, task, request_id: str) -> bool:
    key = delivery_key(task.name, request_id)
    task_id = str(uuid4())
    if not await redis.set(key, task_id, nx=True, ex=DELIVERY_TTL):
        return False
    try:
        await asyncio.to_thread(task.apply_async, args=[request_id], task_id=task_id, retry=False)
    except BaseException:
        with suppress(RedisError):
            await redis.eval(UPDATE_DELIVERY, 1, key, task_id, "0")
        raise
    return True


async def maintain_delivery(task_name: str, request_id: str, task_id: str, ttl: int) -> None:
    redis = create_redis_client()
    try:
        await redis.eval(UPDATE_DELIVERY, 1, delivery_key(task_name, request_id), task_id, str(ttl))
    finally:
        await redis.aclose()
