from typing import Annotated
from fastapi import APIRouter, Depends, HTTPException, status
from redis.asyncio import Redis
from redis.exceptions import RedisError
from service.redis_client import get_redis
from service.schemas import AcceptedRequest, CveList
from service.storage import save_cve_request
from service.tasks import publish_cve_request


router = APIRouter(tags=["CVE"])

@router.post(
    "/cves",
    status_code=status.HTTP_200_OK,
    response_model=AcceptedRequest,
    summary="Receive a list of CVEs",
    description="Save a list of CVEs to Redis and return a confirmation with its request ID",
    responses={503: {"description": "Could not confirm that the request was saved to Redis"}},
)
async def receive_cves(
    payload: CveList,
    redis: Annotated[Redis, Depends(get_redis)],
) -> dict[str, str]:
    try:
        request_id = await save_cve_request(redis, payload)
    except RedisError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Could not save the request to Redis",
        ) from exc

    await publish_cve_request(request_id, redis)
    return {"message": "accepted", "request_id": request_id}
