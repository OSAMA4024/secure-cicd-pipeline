import uuid

from sqlalchemy import Column, DateTime, ForeignKey, String
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.sql import func

from app.database import Base


class Build(Base):
    __tablename__ = "builds"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    build_number = Column(String(100), nullable=False, unique=True, index=True)
    commit_sha = Column(String(255), nullable=True)
    branch = Column(String(255), nullable=True)
    repository = Column(String(255), nullable=True)
    status = Column(String(30), nullable=False, default="Created")
    metadata_json = Column("metadata", JSONB, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class BuildFinding(Base):
    __tablename__ = "build_findings"

    build_id = Column(UUID(as_uuid=True), ForeignKey("builds.id", ondelete="CASCADE"), primary_key=True)
    finding_id = Column(UUID(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True)
