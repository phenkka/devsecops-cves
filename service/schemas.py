from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID
from pydantic import BaseModel, ConfigDict, Field, StringConstraints


CveId = Annotated[
    str,
    StringConstraints(strict=True, pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$"),
]

class CveList(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cves: Annotated[
        list[CveId],
        Field(min_length=1, examples=[["CVE-2021-44228", "CVE-2022-22965"]]),
    ]


class AcceptedRequest(BaseModel):
    message: Literal["accepted"]
    request_id: UUID

class RequestStatus(StrEnum):
    PENDING = "pending"
    PROCESSING = "processing"
    ENRICHED = "enriched"
    UPDATING_POLICY = "updating_policy"
    POLICY_UPDATED = "policy_updated"
    PREPARING_ALERT = "preparing_alert"
    READY = "ready"

LookupStatus = Literal["pending", "confirmed", "unconfirmed", "partial"]
SourceState = Literal["found", "not_found", "partial", "unresolved", "error"]

class SourceResult(BaseModel):
    status: SourceState
    issues: list[str] = Field(default_factory=list)
    checked_at: datetime | None = None
    last_success_at: datetime | None = None
    stale: bool = False

class AlertCve(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cve: CveId
    codescoring_status: SourceState
    cve_cna_status: SourceState
    issues: list[str]
    matches: list[dict]
    lookup_status: LookupStatus = "unconfirmed"
    sources: dict[str, SourceResult] = Field(default_factory=dict)

class AlertData(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: UUID
    policy_id: int
    policy_status: Literal["updated"] = "updated"
    revision: int = Field(default=1, ge=1)
    cves: list[AlertCve]

class DefectDojoFinding(BaseModel):
    cve: CveId
    project_id: int
    dependency_id: int
    test_id: int | None = None
    finding_id: int | None = None
    status: Literal["synced", "error", "skipped"]
    error: str | None = None

class DefectDojoDelivery(BaseModel):
    status: Literal["pending", "partial", "synced"]
    revision: int
    findings: list[DefectDojoFinding] = Field(default_factory=list)
    skipped_projects: dict[str, str] = Field(default_factory=dict)
    updated_at: datetime | None = None
    next_retry_at: datetime | None = None

class RequestResult(BaseModel):
    request_id: UUID
    cves: list[CveId]
    status: RequestStatus
    created_at: datetime
    updated_at: datetime | None = None
    completed_at: datetime | None = None
    last_error: str | None = None
    failed_stage: Literal["discovery", "policy", "alert"] | None = None
    alert: AlertData | None = None
    defectdojo: DefectDojoDelivery | None = None
    policy_status: Literal["pending", "updated"] = "pending"
    lookup_status: LookupStatus = "pending"
    next_check_at: datetime | None = None
    revision: int = Field(default=0, ge=0)


class AlertComponent(BaseModel):
    name: str
    version: str | None
    purl: str | None
    technology: str | None

class AlertProject(BaseModel):
    pk: int
    name: str
    version_pk: int
    version_name: str

class AlertFile(BaseModel):
    path: str
    url: str | None = None

class AlertParent(BaseModel):
    name: str
    version: str | None

class AlertLocation(BaseModel):
    files: list[AlertFile] | None
    relation: str | None
    environments: list[str]
    parents: list[AlertParent] | None = None
    requirement: str | None = None
    match_type: str | None = None

class ApplicabilityCondition(BaseModel):
    source: str
    conditions: dict

class AlertMatch(BaseModel):
    project: AlertProject
    component: AlertComponent
    locations: list[AlertLocation]
    fixed_versions: list[str]
    reachable: bool | None
    sources: list[str]
    applicability_conditions: list[ApplicabilityCondition]

class CveAlertResult(BaseModel):
    cve: CveId
    lookup_status: LookupStatus
    issues: list[str]
    sources: dict[str, SourceResult]
    matches: list[AlertMatch]

class AlertResult(BaseModel):
    policy_id: int
    cves: list[CveAlertResult]

class CveRequestResult(RequestResult):
    alert: AlertResult | None = None
