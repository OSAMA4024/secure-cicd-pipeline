import json
from uuid import UUID

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, Query
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_application
from app.database import get_db
from app.models import Build, BuildFinding, Finding, ScanReport, SbomComponent
from app.models.identity import Application
from app.schemas.scan_report import NormalizeReportResponse, ScanReportResponse, SbomComponentResponse
from app.services.deduplication import correlate_findings, process_finding
from app.services.normalization import normalize_report

SUPPORTED_SCANNERS = {"gitleaks", "semgrep", "trivy", "checkov", "zap", "syft"}
MAX_REPORT_SIZE = 20 * 1024 * 1024

router = APIRouter(prefix="/reports", tags=["Security Reports"])


@router.post("/upload/{scanner}", response_model=ScanReportResponse, status_code=201)
async def upload_report(
    scanner: str,
    file: UploadFile = File(...),
    build_id: UUID | None = Query(default=None),
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    scanner = scanner.lower()
    if scanner not in SUPPORTED_SCANNERS:
        raise HTTPException(status_code=422, detail=f"Unsupported scanner: {scanner}")
    if not file.filename or not file.filename.lower().endswith(".json"):
        raise HTTPException(status_code=422, detail="Report file must use the .json extension")

    try:
        content = await file.read(MAX_REPORT_SIZE + 1)
    finally:
        await file.close()

    if len(content) > MAX_REPORT_SIZE:
        raise HTTPException(status_code=413, detail="Report file exceeds the 20 MB upload limit")
    if not content:
        raise HTTPException(status_code=422, detail="Report file is empty")
    if build_id:
        if not db.query(Build).filter(
            Build.id == build_id,
            Build.application_id == application.id,
        ).first():
            raise HTTPException(status_code=404, detail="Build not found")

    try:
        raw_report = json.loads(content)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=422, detail="Malformed JSON report")

    if not isinstance(raw_report, (dict, list)):
        raise HTTPException(status_code=422, detail="JSON report must contain an object or array")

    report = ScanReport(
        scanner=scanner,
        filename=file.filename,
        report_type="sbom" if scanner == "syft" else "security",
        application_id=application.id,
        raw_report=raw_report,
        build_id=build_id,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report


@router.get("/", response_model=list[ScanReportResponse])
def list_reports(
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    return db.query(ScanReport).filter(
        ScanReport.application_id == application.id
    ).order_by(ScanReport.uploaded_at.desc()).all()


@router.get("/sbom/components", response_model=list[SbomComponentResponse])
def list_sbom_components(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=1000),
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    return db.query(SbomComponent).join(
        ScanReport, ScanReport.id == SbomComponent.report_id
    ).filter(
        ScanReport.application_id == application.id
    ).order_by(SbomComponent.name.asc()).offset(skip).limit(limit).all()


@router.get("/{report_id}", response_model=ScanReportResponse)
def get_report(
    report_id: UUID,
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    report = db.query(ScanReport).filter(
        ScanReport.id == report_id,
        ScanReport.application_id == application.id,
    ).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return report


@router.post("/{report_id}/normalize", response_model=NormalizeReportResponse)
def normalize_report_endpoint(
    report_id: UUID,
    application: Application = Depends(get_current_application),
    db: Session = Depends(get_db),
):
    report = db.query(ScanReport).filter(
        ScanReport.id == report_id,
        ScanReport.application_id == application.id,
    ).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    try:
        normalized = normalize_report(report.scanner, report.raw_report)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    created = 0
    updated = 0
    sbom_components = 0
    created_findings: list[Finding] = []

    if report.scanner == "syft":
        for component in normalized:
            existing = db.query(SbomComponent).filter(
                SbomComponent.report_id == report.id,
                SbomComponent.component_id == component["component_id"],
            ).first()
            if existing:
                continue
            db.add(SbomComponent(report_id=report.id, **component))
            sbom_components += 1
    else:
        for finding_data in normalized:
            finding, was_created = process_finding(db, finding_data, application_id=application.id)
            if report.build_id:
                exists = db.query(BuildFinding).filter(
                    BuildFinding.build_id == report.build_id,
                    BuildFinding.finding_id == finding.id,
                ).first()
                if not exists:
                    db.add(BuildFinding(build_id=report.build_id, finding_id=finding.id))
            if was_created:
                created += 1
                created_findings.append(finding)
            else:
                updated += 1

    db.commit()
    correlate_findings(
        db,
        db.query(Finding).filter(Finding.application_id == application.id).all(),
        application_id=application.id,
    )
    db.commit()

    return NormalizeReportResponse(
        report_id=report.id,
        scanner=report.scanner,
        normalized_findings=len(normalized),
        created_findings=created,
        updated_findings=updated,
        sbom_components=sbom_components,
    )
