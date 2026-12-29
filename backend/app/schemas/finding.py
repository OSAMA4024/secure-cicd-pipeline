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


class FindingCreate(FindingBase):
    pass


class FindingResponse(FindingBase):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    first_detected: datetime
    last_detected: datetime
