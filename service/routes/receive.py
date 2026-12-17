from uuid import uuid4
from fastapi import APIRouter, HTTPException, status
from kombu.exceptions import OperationalError
from service.schemas import AcceptedRequest, CveList
from service.tasks import process_cves


router = APIRouter(tags=["CVE"])


@router.post(
    "/cves",
    status_code=status.HTTP_200_OK,
    response_model=AcceptedRequest,
    summary="Receive a list of CVEs",
    description="Publish the CVE list to Celery and return an ID for tracing the task in the logs",
    responses={503: {"description": "Could not publish the task"}},
)
def receive_cves(payload: CveList) -> dict[str, str]:
    request_id = str(uuid4())
    try:
        process_cves.apply_async(args=[list(dict.fromkeys(payload.cves))], task_id=request_id)
    except (OperationalError, OSError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Could not publish the CVE task",
        ) from exc
    return {"message": "accepted", "request_id": request_id}
