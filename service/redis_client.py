import os
from contextlib import asynccontextmanager
from typing import AsyncIterator
from fastapi import FastAPI, Request
from redis.asyncio import Redis


def create_redis_client() -> Redis:
    return Redis.from_url(
        os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0"),
        decode_responses=True,
        socket_connect_timeout=3,
        socket_timeout=3,
    )

@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    client = create_redis_client()
    app.state.redis = client
    try:
        await client.ping()
        yield
    finally:
        await client.aclose()

def get_redis(request: Request) -> Redis:
    return request.app.state.redis
