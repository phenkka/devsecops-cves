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


class AlertComponent(BaseModel):
    name: str
    version: str | None
    package_url: str | None = None


class AlertProject(BaseModel):
    pk: int
    name: str


class ProjectDefectDojoResult(BaseModel):
    asset_url: str | None = None
    check_status: Literal["disabled", "checked", "skipped"] = "disabled"
    error: str | None = None


class AlertMatch(BaseModel):
    project: AlertProject
    component: AlertComponent
    alert_priority: Literal["normal", "high"] = "normal"
    defectdojo: ProjectDefectDojoResult = Field(default_factory=ProjectDefectDojoResult)
    fixed_versions: list[str]


class CveAlertResult(BaseModel):
    cve: CveId
    severity: Literal["info", "low", "medium", "high", "critical"] | None = None
    lookup_status: Literal["confirmed", "unconfirmed", "partial"]
    matches: list[AlertMatch]
