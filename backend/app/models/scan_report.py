import uuid

from sqlalchemy import Column, String, DateTime, ForeignKey
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.sql import func

from app.database import Base


class ScanReport(Base):
    __tablename__ = "scan_reports"

    id = Column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4
    )

    scanner = Column(
        String(50),
        nullable=False,
        index=True
    )

    filename = Column(
        String(255),
        nullable=False
    )

    report_type = Column(
        String(30),
        nullable=False
    )

    application_id = Column(
        UUID(as_uuid=True),
        ForeignKey("applications.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    build_id = Column(UUID(as_uuid=True), nullable=True, index=True)

    raw_report = Column(
        JSONB,
        nullable=False
    )

    uploaded_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )
