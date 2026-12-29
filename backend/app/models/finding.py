from sqlalchemy import Column, String, Text, Float, DateTime
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func
import uuid

from app.database import Base


class Finding(Base):
    __tablename__ = "findings"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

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
