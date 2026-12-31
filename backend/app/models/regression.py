import uuid

from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func

from app.database import Base


class RegressionComparison(Base):
    __tablename__ = "regression_comparisons"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    current_build_id = Column(UUID(as_uuid=True), ForeignKey("builds.id"), nullable=False, index=True)
    baseline_build_id = Column(UUID(as_uuid=True), ForeignKey("builds.id"), nullable=False, index=True)
    new_count = Column(Integer, nullable=False, default=0)
    resolved_count = Column(Integer, nullable=False, default=0)
    unchanged_count = Column(Integer, nullable=False, default=0)
    severity_increased_count = Column(Integer, nullable=False, default=0)
    severity_decreased_count = Column(Integer, nullable=False, default=0)
    risk_increased_count = Column(Integer, nullable=False, default=0)
    risk_decreased_count = Column(Integer, nullable=False, default=0)
    identity_limitations = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class RegressionRecord(Base):
    __tablename__ = "regression_records"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    comparison_id = Column(UUID(as_uuid=True), ForeignKey("regression_comparisons.id"), nullable=False, index=True)
    change_type = Column(String(30), nullable=False, index=True)
    finding_identity = Column(String(255), nullable=False)
    finding_id = Column(UUID(as_uuid=True), nullable=True)
    scanner = Column(String(50), nullable=False)
    title = Column(String(255), nullable=True)
    baseline_severity = Column(String(20), nullable=True)
    current_severity = Column(String(20), nullable=True)
    baseline_risk_score = Column(Float, nullable=True)
    current_risk_score = Column(Float, nullable=True)
