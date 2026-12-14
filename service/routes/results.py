from typing import Annotated
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, status
from redis.asyncio import Redis
from redis.exceptions import RedisError
from service.redis_client import get_redis
from service.schemas import CveRequestResult
from service.funcs.prepare_alert import format_request_result
from service.storage import get_cve_request


router = APIRouter(tags=["CVE"])

@router.get(
    "/cves/{request_id}",
    response_model=CveRequestResult,
    summary="Get request status and alert data",
    description="Poll by request ID. Alert matches contain project versions, component coordinates and file locations. Reading does not delete them.",
    responses={
        404: {"description": "Request not found"},
        503: {"description": "Redis unavailable"},
    },
)
async def get_result(
    request_id: UUID,
    redis: Annotated[Redis, Depends(get_redis)],
) -> CveRequestResult:
    try:
        stored = await get_cve_request(redis, str(request_id))
        result = None if stored is None else format_request_result(stored)
    except RedisError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Could not read the request from Redis",
        ) from exc
    except (ValueError, KeyError, TypeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Stored request data is invalid",
        ) from exc
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Request not found")
    return result
