from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class ScanReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    scanner: str
    filename: str
    report_type: str
    uploaded_at: datetime
    application_id: UUID | None
    build_id: UUID | None


class SbomComponentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    report_id: UUID
    component_id: str | None
    name: str
    version: str | None
    component_type: str | None
    purl: str | None
    location: str | None


class NormalizeReportResponse(BaseModel):
    report_id: UUID
    scanner: str
    normalized_findings: int
    created_findings: int
    updated_findings: int
    sbom_components: int = 0
