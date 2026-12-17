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

Severity = Literal["info", "low", "medium", "high", "critical"]

class AlertCve(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cve: CveId
    severity: Severity | None = None
    severity_source: str | None = None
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

AlertPriority = Literal["normal", "high"]
PriorityReason = Literal["external", "endpoint_domain"]
PriorityCheck = Literal["disabled", "pending", "checked", "error", "skipped"]


class DefectDojoEndpoint(BaseModel):
    id: int = Field(strict=True, gt=0)
    host: str
    protocol: str | None = None
    port: int | None = Field(default=None, strict=True)
    path: str | None = None
    status: str | None = None
    matched_domain: str


class DefectDojoProject(BaseModel):
    project_id: int
    project_name: str
    product_id: int | None = None
    status: Literal["checked", "error", "skipped"]
    priority: AlertPriority = "normal"
    priority_reasons: list[PriorityReason] = Field(default_factory=list)
    external: bool | None = Field(default=None, strict=True)
    deployed_regions: list[str] = Field(default_factory=list)
    metadata_status: Literal["pending", "checked", "error"] = "pending"
    endpoints_status: Literal["pending", "checked", "error"] = "pending"
    metadata_stale: bool = False
    endpoints_stale: bool = False
    priority_endpoints: list[DefectDojoEndpoint] = Field(default_factory=list)
    endpoint_count: int | None = Field(default=None, ge=0)
    error: str | None = None
    checked_at: datetime | None = None
    stale: bool = False


class DefectDojoEnrichment(BaseModel):
    base_url: str | None = None
    status: Literal["pending", "partial", "checked"]
    revision: int
    domains: list[str] = Field(default_factory=list)
    projects: list[DefectDojoProject] = Field(default_factory=list)
    skipped_projects: dict[str, str] = Field(default_factory=dict)
    updated_at: datetime | None = None
    next_retry_at: datetime | None = None


class MattermostDelivery(BaseModel):
    status: Literal["pending", "waiting_data", "sent", "error"]
    revision: int = Field(ge=1)
    attempts: int = Field(default=0, ge=0)
    sent_at: datetime | None = None
    last_error: str | None = None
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
    defectdojo: DefectDojoEnrichment | None = None
    mattermost: MattermostDelivery | None = None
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

class EndpointDomain(BaseModel):
    host: str
    matched_domain: str
    endpoint_count: int
    endpoints_url: str | None


class ProjectDefectDojoResult(BaseModel):
    product_id: int | None = None
    product_url: str | None = None
    check_status: PriorityCheck = "disabled"
    checked_at: datetime | None = None
    using_previous_result: bool = False
    metadata_status: Literal["pending", "checked", "error"] = "pending"
    endpoints_status: Literal["pending", "checked", "error"] = "pending"
    metadata_using_previous_result: bool = False
    endpoints_using_previous_result: bool = False
    total_endpoint_count: int | None = None
    matching_endpoint_count: int = 0
    matching_domains: list[EndpointDomain] = Field(default_factory=list)
    error: str | None = None


class AlertMatch(BaseModel):
    project: AlertProject
    component: AlertComponent
    alert_priority: AlertPriority = "normal"
    alert_priority_reasons: list[PriorityReason] = Field(default_factory=list)
    external: bool | None = Field(default=None, strict=True)
    deployed_regions: list[str] = Field(default_factory=list)
    defectdojo: ProjectDefectDojoResult = Field(default_factory=ProjectDefectDojoResult)
    locations: list[AlertLocation]
    fixed_versions: list[str]
    reachable: bool | None
    sources: list[str]
    applicability_conditions: list[ApplicabilityCondition]


class CveAlertResult(BaseModel):
    cve: CveId
    severity: Severity | None = None
    severity_source: str | None = None
    lookup_status: LookupStatus
    issues: list[str]
    sources: dict[str, SourceResult]
    matches: list[AlertMatch]


class DefectDojoSummary(BaseModel):
    status: Literal["pending", "partial", "checked"]
    project_count: int
    pending_project_count: int
    checked_project_count: int
    error_project_count: int
    skipped_project_count: int
    updated_at: datetime | None
    next_retry_at: datetime | None


class AlertResult(BaseModel):
    policy_id: int
    cves: list[CveAlertResult]

class CveRequestResult(RequestResult):
    alert: AlertResult | None = None
    defectdojo: DefectDojoSummary | None = None
