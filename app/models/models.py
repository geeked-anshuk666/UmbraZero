"""SQLAlchemy ORM models for Umbra Zero."""
import uuid
from typing import Optional, List
from sqlalchemy import Boolean, Float, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


class Endpoint(Base):
    __tablename__ = "endpoints"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    path: Mapped[str] = mapped_column(String, nullable=False)
    method: Mapped[str] = mapped_column(String, nullable=False)
    is_shadow: Mapped[bool] = mapped_column(Boolean, default=False)

    incidents: Mapped[list["Incident"]] = relationship(back_populates="endpoint")


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    endpoint_id: Mapped[str] = mapped_column(String, ForeignKey("endpoints.id"))
    cvss_score: Mapped[float] = mapped_column(Float, nullable=True)
    threat_analysis: Mapped[str] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String, default="DETECTED")
    is_cancelled: Mapped[bool] = mapped_column(Boolean, default=False)
    is_dismissed: Mapped[bool] = mapped_column(Boolean, default=False)
    # JSON array of streaming log lines from all 3 agents - powers the SSE terminal
    agent_logs: Mapped[str] = mapped_column(Text, default="[]")

    endpoint: Mapped["Endpoint"] = relationship(back_populates="incidents")
    mitigation: Mapped["Mitigation"] = relationship(back_populates="incident", uselist=False)


class Mitigation(Base):
    __tablename__ = "mitigations"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    incident_id: Mapped[str] = mapped_column(String, ForeignKey("incidents.id"))
    nginx_rule: Mapped[str] = mapped_column(Text, nullable=True)
    k8s_policy: Mapped[str] = mapped_column(Text, nullable=True)
    fastapi_patch: Mapped[str] = mapped_column(Text, nullable=True)
    cloudflare_rule: Mapped[str] = mapped_column(Text, nullable=True)
    terraform_plan: Mapped[str] = mapped_column(Text, nullable=True)
    iam_policy: Mapped[Optional[str]] = mapped_column(Text, nullable=True) # AWS IAM Policy
    suricata_rule: Mapped[Optional[str]] = mapped_column(Text, nullable=True) # Suricata IDS rule
    openapi_spec: Mapped[Optional[str]] = mapped_column(Text, nullable=True) # OpenAPI 3.0 Spec
    validation_script: Mapped[Optional[str]] = mapped_column(Text, nullable=True) # Python testing script

    incident: Mapped["Incident"] = relationship(back_populates="mitigation")
