import asyncio
import logging
import os
from typing import Annotated, AsyncIterator
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import ValidationError
from service.codescoring import validate_api_url
from service.funcs.collect_inventory import get_inventory_timeout
from service.schemas import InventoryResult
from service.funcs.utils.cancellation import ClientDisconnected, run_until_disconnected


router = APIRouter(tags=["Inventory"])
logger = logging.getLogger("uvicorn.error")


async def get_inventory_http() -> AsyncIterator[httpx.AsyncClient]:
    url = validate_api_url(os.getenv("INVENTORY_WORKER_URL", "http://127.0.0.1:8082"))
    async with httpx.AsyncClient(
        base_url=url, timeout=httpx.Timeout(get_inventory_timeout() + 10, connect=3),
        follow_redirects=False, trust_env=False,
    ) as client:
        yield client


@router.get(
    "/inventory", response_model=InventoryResult,
    summary="Collect used components from CodeScoring on demand",
    description="Wait for the inventory worker and return components from projects and containers. Nothing is saved.",
    responses={
        429: {"description": "Inventory worker is busy; retry later"},
        502: {"description": "Incomplete or invalid inventory from an upstream service"},
        503: {"description": "Inventory worker is unavailable"},
        504: {"description": "Inventory collection timed out"},
    },
)
async def get_inventory(
    request: Request,
    http: Annotated[httpx.AsyncClient, Depends(get_inventory_http)],
) -> Response:
    try:
        async with asyncio.timeout(get_inventory_timeout() + 10):
            upstream = await run_until_disconnected(request, http.get("/inventory"))
    except ClientDisconnected:
        logger.info("Inventory request cancelled: client disconnected")
        return Response(status_code=499, headers={"Cache-Control": "no-store"})
    except (TimeoutError, httpx.TimeoutException) as exc:
        raise HTTPException(status_code=504, detail="Inventory collection timed out") from exc
    except httpx.RequestError as exc:
        logger.error("Inventory worker connection failed: %s", type(exc).__name__)
        raise HTTPException(status_code=503, detail="Inventory worker is unavailable") from exc
    if upstream.status_code == 429:
        raise HTTPException(
            status_code=429, detail="Inventory collection is already running",
            headers={"Retry-After": "5", "Cache-Control": "no-store"},
        )
    if upstream.status_code == 504:
        raise HTTPException(status_code=504, detail="Inventory collection timed out")
    if upstream.status_code != 200:
        logger.error("Inventory worker returned HTTP %s", upstream.status_code)
        raise HTTPException(status_code=502, detail="Could not collect the complete inventory")
    try:
        InventoryResult.model_validate_json(upstream.content)
    except ValidationError as exc:
        raise HTTPException(status_code=502, detail="Inventory worker returned invalid data") from exc
    return Response(
        content=upstream.content, media_type="application/json",
        headers={"Cache-Control": "no-store"},
    )
