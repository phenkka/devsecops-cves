import asyncio
from contextlib import asynccontextmanager
import httpx
import pytest
from fastapi import Request
from main import app
from service.codescoring import CodeScoringClient
from service.funcs.inventory_worker import create_inventory_app
from service.funcs.utils.cancellation import ClientDisconnected, run_until_disconnected
from service.routes.inventory import get_inventory_http


def connection():
    messages = asyncio.Queue()
    messages.put_nowait({"type": "http.request", "body": b"", "more_body": False})
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": "GET", "scheme": "http", "path": "/inventory", "raw_path": b"/inventory",
        "query_string": b"", "root_path": "", "headers": [],
        "client": ("127.0.0.1", 12345), "server": ("127.0.0.1", 8000),
    }
    sent = []
    async def send(message):
        sent.append(message)
    return scope, messages, sent, send


def test_disconnect_cancels_operation_and_waits_for_cleanup():
    async def scenario():
        scope, messages, _, _ = connection()
        started, cleaned = asyncio.Event(), asyncio.Event()
        async def operation():
            started.set()
            try:
                await asyncio.sleep(10)
            finally:
                cleaned.set()
        task = asyncio.create_task(run_until_disconnected(Request(scope, messages.get), operation()))
        await started.wait()
        await messages.put({"type": "http.disconnect"})
        with pytest.raises(ClientDisconnected):
            await task
        assert cleaned.is_set()
    asyncio.run(scenario())


def test_operation_failure_is_preserved_and_connection_watcher_is_cleaned():
    async def scenario():
        scope, messages, _, _ = connection()
        async def operation():
            raise ValueError("operation failed")
        before = asyncio.all_tasks()
        with pytest.raises(ValueError, match="operation failed"):
            await run_until_disconnected(Request(scope, messages.get), operation())
        assert asyncio.all_tasks() == before
    asyncio.run(scenario())


def test_external_cancellation_cleans_operation_and_watcher():
    async def scenario():
        scope, messages, _, _ = connection()
        started, cleaned = asyncio.Event(), asyncio.Event()
        async def operation():
            started.set()
            try:
                await asyncio.sleep(10)
            finally:
                cleaned.set()
        before = asyncio.all_tasks()
        task = asyncio.create_task(run_until_disconnected(Request(scope, messages.get), operation()))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert cleaned.is_set()
        assert asyncio.all_tasks() == before
    asyncio.run(scenario())


def test_worker_http_disconnect_stops_catalog_request_and_releases_lock(monkeypatch):
    async def scenario():
        entered, cleaned = asyncio.Event(), asyncio.Event()
        blocked = True
        calls = []
        async def handler(request):
            calls.append(request)
            if blocked:
                entered.set()
                try:
                    await asyncio.sleep(10)
                finally:
                    cleaned.set()
            return httpx.Response(200, json={"count": 0, "next": None, "results": []})
        @asynccontextmanager
        async def create_client(url, token):
            async with httpx.AsyncClient(base_url=url, transport=httpx.MockTransport(handler)) as http:
                yield CodeScoringClient(http)
        monkeypatch.setenv("CODESCORING_URL", "http://codescoring.test")
        monkeypatch.setenv("CODESCORING_TOKEN", "test-token")
        monkeypatch.setattr("service.funcs.inventory_worker.create_codescoring_client", create_client)
        worker = create_inventory_app()
        async with worker.router.lifespan_context(worker):
            scope, messages, sent, send = connection()
            task = asyncio.create_task(worker(scope, messages.get, send))
            await entered.wait()
            await messages.put({"type": "http.disconnect"})
            await asyncio.wait_for(task, 1)
            assert cleaned.is_set()
            assert len(calls) == 1
            assert not worker.state.collection_lock.locked()
            assert sent[0]["status"] == 499
            blocked = False
            async with httpx.AsyncClient(base_url="http://worker.test", transport=httpx.ASGITransport(app=worker)) as http:
                result = await http.get("/inventory")
                assert result.status_code == 200 and result.json() == {"components": []}
            assert len(calls) == 3
    asyncio.run(scenario())


def test_api_http_disconnect_cancels_outgoing_worker_request():
    async def scenario():
        entered, cleaned = asyncio.Event(), asyncio.Event()
        async def handler(request):
            entered.set()
            try:
                await asyncio.sleep(10)
            finally:
                cleaned.set()
        async def override():
            async with httpx.AsyncClient(base_url="http://worker.test", transport=httpx.MockTransport(handler)) as http:
                yield http
        app.dependency_overrides[get_inventory_http] = override
        try:
            scope, messages, sent, send = connection()
            task = asyncio.create_task(app(scope, messages.get, send))
            await entered.wait()
            await messages.put({"type": "http.disconnect"})
            await asyncio.wait_for(task, 1)
            assert cleaned.is_set()
            assert sent[0]["status"] == 499
        finally:
            app.dependency_overrides.pop(get_inventory_http, None)
    asyncio.run(scenario())
