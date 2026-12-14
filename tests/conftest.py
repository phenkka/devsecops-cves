from unittest.mock import AsyncMock, MagicMock
import pytest
from fastapi.testclient import TestClient
from main import app


@pytest.fixture
def redis_client(monkeypatch):
    redis = MagicMock()
    redis.ping = AsyncMock(return_value=True)
    redis.aclose = AsyncMock()
    pipe = MagicMock()
    pipe.__aenter__ = AsyncMock(return_value=pipe)
    pipe.__aexit__ = AsyncMock(return_value=None)
    pipe.execute = AsyncMock(return_value=[4, 1])
    redis.pipeline.return_value = pipe
    monkeypatch.setattr("service.redis_client.create_redis_client", lambda: redis)
    return redis


@pytest.fixture
def client(redis_client):
    with TestClient(app) as client:
        yield client


