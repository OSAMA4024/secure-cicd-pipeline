from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class FindingBase(BaseModel):
    scanner: str = Field(min_length=1, max_length=50)
    title: str = Field(min_length=1, max_length=255)
    description: str | None = None

    severity: str = Field(min_length=1, max_length=20)

    file_path: str | None = None
    rule_id: str | None = None
    package_name: str | None = None
    location: str | None = None
    correlation_key: str | None = None

    status: str = "Open"
    risk_score: float | None = Field(default=None, ge=0, le=100)
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    cvss_vector: str | None = None
    cvss_version: str | None = None
    cvss_source: str | None = None
    cvss_updated_at: datetime | None = None
    epss_probability: float | None = Field(default=None, ge=0, le=1)
    epss_percentile: float | None = Field(default=None, ge=0, le=1)
    epss_score_date: datetime | None = None
    epss_updated_at: datetime | None = None
    risk_formula_version: str | None = None
    risk_calculated_at: datetime | None = None
    risk_category: str | None = None
    risk_status: str | None = None
    risk_classified_at: datetime | None = None
    build_id: UUID | None = None


class FindingCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scanner: str = Field(min_length=1, max_length=50)
    title: str = Field(min_length=1, max_length=255)
    description: str | None = None
    severity: str = Field(min_length=1, max_length=20)
    file_path: str | None = None
    rule_id: str | None = None
    package_name: str | None = None
    location: str | None = None
    correlation_key: str | None = None
    build_id: UUID | None = None


class FindingResponse(FindingBase):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    application_id: UUID | None
    first_detected: datetime
    last_detected: datetime
