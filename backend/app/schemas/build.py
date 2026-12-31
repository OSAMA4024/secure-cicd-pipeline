from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class BuildResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    application_id: UUID | None
    build_number: str
    commit_sha: str | None
    branch: str | None
    repository: str | None
    status: str
    metadata_json: dict[str, Any] | None
    created_at: datetime
    finding_count: int = 0
    report_count: int = 0
    average_risk_score: float | None = None
    maximum_risk_score: float | None = None
