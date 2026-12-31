from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_application
from app.database import get_db
from app.models import Build, Finding
from app.models.identity import Application
from app.schemas.finding import FindingCreate, FindingResponse

router = APIRouter(
    prefix="/findings",
    tags=["Security Findings"]
)


@router.post("/", response_model=FindingResponse, status_code=201)
def create_finding(
    finding: FindingCreate,
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db)
):
    values = finding.model_dump(exclude={"build_id"})
    build_id = finding.build_id
    if build_id is not None and not db.query(Build).filter(
        Build.id == build_id,
        Build.application_id == application.id,
    ).first():
        raise HTTPException(status_code=404, detail="Build not found")
    new_finding = Finding(**values, application_id=application.id, build_id=build_id)

    db.add(new_finding)
    db.commit()
    db.refresh(new_finding)

    return new_finding


@router.get("/", response_model=list[FindingResponse])
def get_findings(
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    findings = db.query(Finding).order_by(
        Finding.first_detected.desc()
    ).filter(Finding.application_id == application.id).all()

    return findings


@router.get("/{finding_id}", response_model=FindingResponse)
def get_finding(
    finding_id: UUID,
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    finding = db.query(Finding).filter(
        Finding.id == finding_id,
        Finding.application_id == application.id,
    ).first()

    if not finding:
        raise HTTPException(
            status_code=404,
            detail="Finding not found"
        )

    return finding
