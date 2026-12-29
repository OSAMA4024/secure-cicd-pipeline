import uuid

from sqlalchemy import Column, String, Text
from sqlalchemy.dialects.postgresql import UUID

from app.database import Base


class SbomComponent(Base):
    __tablename__ = "sbom_components"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    report_id = Column(UUID(as_uuid=True), nullable=False, index=True)
    component_id = Column(String(255), nullable=True)
    name = Column(String(255), nullable=False)
    version = Column(String(255), nullable=True)
    component_type = Column(String(100), nullable=True)
    purl = Column(Text, nullable=True)
    location = Column(Text, nullable=True)
