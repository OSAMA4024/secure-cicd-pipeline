import uuid

from sqlalchemy import Column, DateTime, String, Text
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.sql import func

from app.database import Base


class PolicyEvaluation(Base):
    __tablename__ = "policy_evaluations"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    build_id = Column(UUID(as_uuid=True), nullable=True, index=True)
    evaluation_status = Column(String(30), nullable=False)
    policy_version = Column(String(100), nullable=False)
    decision = Column(String(30), nullable=False)
    violations = Column(JSONB, nullable=False, default=list)
    warnings = Column(JSONB, nullable=False, default=list)
    explanations = Column(JSONB, nullable=False, default=list)
    raw_output = Column(JSONB, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
