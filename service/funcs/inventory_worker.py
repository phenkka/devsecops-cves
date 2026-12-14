import asyncio
import logging
import os
from contextlib import asynccontextmanager
from typing import AsyncIterator
import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from service.codescoring import CodeScoringError, create_codescoring_client
from service.funcs.collect_inventory import collect_inventory, get_inventory_timeout
from service.schemas import InventoryResult
from service.funcs.utils.cancellation import ClientDisconnected, run_until_disconnected


logger = logging.getLogger("uvicorn.error")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.collection_timeout = get_inventory_timeout()
    app.state.collection_lock = asyncio.Lock()
    async with create_codescoring_client(
        os.environ["CODESCORING_URL"], os.environ["CODESCORING_TOKEN"],
    ) as client:
        app.state.codescoring = client
        yield


def create_inventory_app() -> FastAPI:
    app = FastAPI(title="Inventory worker", lifespan=lifespan)

    @app.get("/inventory", response_model=InventoryResult)
    async def get_inventory(request: Request, response: Response) -> InventoryResult | Response:
        lock = request.app.state.collection_lock
        if lock.locked():
            raise HTTPException(
                status_code=429, detail="Inventory collection is already running",
                headers={"Retry-After": "5", "Cache-Control": "no-store"},
            )
        async with lock:
            try:
                async with asyncio.timeout(request.app.state.collection_timeout):
                    result = await run_until_disconnected(
                        request, collect_inventory(request.app.state.codescoring),
                    )
            except ClientDisconnected:
                logger.info("Inventory collection cancelled: API connection closed")
                return Response(status_code=499, headers={"Cache-Control": "no-store"})
            except (TimeoutError, httpx.TimeoutException) as exc:
                logger.error("Inventory collection timed out: %s", type(exc).__name__)
                raise HTTPException(
                    status_code=504, detail="CodeScoring inventory collection timed out",
                    headers={"Cache-Control": "no-store"},
                ) from exc
            except (httpx.HTTPError, CodeScoringError) as exc:
                if isinstance(exc, httpx.HTTPStatusError):
                    params = exc.request.url.params
                    logger.error(
                        "CodeScoring inventory failed: HTTP %s, scope=%s, page=%s",
                        exc.response.status_code,
                        "projects" if "has_sca_occurrences" in params else "containers",
                        params.get("page", "unknown"),
                    )
                elif isinstance(exc, CodeScoringError):
                    logger.error("Invalid CodeScoring inventory: %s", exc)
                else:
                    logger.error("CodeScoring inventory connection failed: %s", type(exc).__name__)
                raise HTTPException(
                    status_code=502, detail="Could not collect the complete inventory from CodeScoring",
                    headers={"Cache-Control": "no-store"},
                ) from exc
        response.headers["Cache-Control"] = "no-store"
        return result

    return app


app = create_inventory_app()
