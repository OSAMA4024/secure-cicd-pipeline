from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Finding
from app.schemas.finding import FindingCreate, FindingResponse

router = APIRouter(
    prefix="/findings",
    tags=["Security Findings"]
)


@router.post("/", response_model=FindingResponse, status_code=201)
def create_finding(
    finding: FindingCreate,
    db: Session = Depends(get_db)
):
    new_finding = Finding(**finding.model_dump())

    db.add(new_finding)
    db.commit()
    db.refresh(new_finding)

    return new_finding


@router.get("/", response_model=list[FindingResponse])
def get_findings(db: Session = Depends(get_db)):
    findings = db.query(Finding).order_by(
        Finding.first_detected.desc()
    ).all()

    return findings


@router.get("/{finding_id}", response_model=FindingResponse)
def get_finding(finding_id: str, db: Session = Depends(get_db)):
    finding = db.query(Finding).filter(
        Finding.id == finding_id
    ).first()

    if not finding:
        raise HTTPException(
            status_code=404,
            detail="Finding not found"
        )

    return finding
