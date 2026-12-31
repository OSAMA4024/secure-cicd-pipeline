import uuid

from sqlalchemy import Column, DateTime, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.sql import func

from app.database import Base


class ReleaseDecision(Base):
    __tablename__ = "release_decisions"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    build_id = Column(UUID(as_uuid=True), ForeignKey("builds.id"), nullable=False, index=True)
    decision = Column(String(30), nullable=False, index=True)
    reason = Column(Text, nullable=False)
    policy_version = Column(String(100), nullable=True)
    risk_summary = Column(JSONB, nullable=True)
    regression_summary = Column(JSONB, nullable=True)
    evaluation_status = Column(String(30), nullable=False)
    policy_evaluation_id = Column(UUID(as_uuid=True), ForeignKey("policy_evaluations.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class ReleaseApprovalEvent(Base):
    __tablename__ = "release_approval_events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    decision_id = Column(UUID(as_uuid=True), ForeignKey("release_decisions.id"), nullable=False, index=True)
    approval_status = Column(String(30), nullable=False)
    approver_identity = Column(String(255), nullable=False)
    comment = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
