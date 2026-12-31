from sqlalchemy import Column, String, Text, Float, DateTime, CheckConstraint, ForeignKey
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func
import uuid

from app.database import Base


class Finding(Base):
    __tablename__ = "findings"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    application_id = Column(
        UUID(as_uuid=True),
        ForeignKey("applications.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    scanner = Column(String(50), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)

    severity = Column(String(20), nullable=False, index=True)

    file_path = Column(Text, nullable=True)
    rule_id = Column(String(255), nullable=True)
    package_name = Column(String(255), nullable=True)
    location = Column(Text, nullable=True)
    correlation_key = Column(String(255), nullable=True, index=True)

    status = Column(String(30), nullable=False, default="Open")

    risk_score = Column(Float, nullable=True)
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(Text, nullable=True)
    cvss_version = Column(String(20), nullable=True)
    cvss_source = Column(String(100), nullable=True)
    cvss_updated_at = Column(DateTime(timezone=True), nullable=True)
    epss_probability = Column(Float, nullable=True)
    epss_percentile = Column(Float, nullable=True)
    epss_score_date = Column(DateTime(timezone=True), nullable=True)
    epss_updated_at = Column(DateTime(timezone=True), nullable=True)
    risk_formula_version = Column(String(50), nullable=True)
    risk_calculated_at = Column(DateTime(timezone=True), nullable=True)
    risk_category = Column(String(20), nullable=True, index=True)
    risk_status = Column(String(20), nullable=True, index=True)
    risk_classified_at = Column(DateTime(timezone=True), nullable=True)
    build_id = Column(UUID(as_uuid=True), nullable=True, index=True)

    __table_args__ = (
        CheckConstraint("cvss_score IS NULL OR (cvss_score >= 0 AND cvss_score <= 10)", name="ck_findings_cvss_score"),
        CheckConstraint("epss_probability IS NULL OR (epss_probability >= 0 AND epss_probability <= 1)", name="ck_findings_epss_probability"),
        CheckConstraint("epss_percentile IS NULL OR (epss_percentile >= 0 AND epss_percentile <= 1)", name="ck_findings_epss_percentile"),
        CheckConstraint("risk_score IS NULL OR (risk_score >= 0 AND risk_score <= 100)", name="ck_findings_risk_score"),
    )

    first_detected = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )

    last_detected = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False
    )
