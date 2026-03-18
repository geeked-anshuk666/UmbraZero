"""Pydantic v2 schemas for request/response validation."""
from pydantic import BaseModel, Field
from typing import Optional


from pydantic import BaseModel, Field, StringConstraints
from typing import Optional, Annotated


class LogEntry(BaseModel):
    method: str = Field(..., pattern="^(GET|POST|PUT|DELETE|PATCH)$")
    path: Annotated[str, StringConstraints(min_length=1, max_length=256, pattern=r"^[a-zA-Z0-9/_.-]+$")]


class IngestPayload(BaseModel):
    logs: list[LogEntry] = Field(..., min_length=1, max_length=100)


class IngestResponse(BaseModel):
    status: str
    shadow_apis_found: int
    incident_ids: list[str]


class EndpointOut(BaseModel):
    id: str
    path: str
    method: str
    is_shadow: bool

    model_config = {"from_attributes": True}


class MitigationOut(BaseModel):
    id: str
    nginx_rule: Optional[str]
    k8s_policy: Optional[str]
    fastapi_patch: Optional[str] = None
    openapi_spec: Optional[str] = None
    validation_script: Optional[str]

    model_config = {"from_attributes": True}


class IncidentOut(BaseModel):
    id: str
    status: str
    cvss_score: Optional[float]
    threat_analysis: Optional[str]
    agent_logs: str  # JSON string - parsed on the frontend
    endpoint: EndpointOut
    mitigation: Optional[MitigationOut]

    model_config = {"from_attributes": True}
