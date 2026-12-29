from app.api.findings import router as findings_router
from app.api.reports import router as reports_router
from fastapi import FastAPI, HTTPException
from sqlalchemy import text

from app.database import engine, test_database_connection

app = FastAPI(
    title="Secure CI/CD Pipeline API",
    description="Backend API for security scanning, policy gates, and risk scoring.",
    version="1.0.0",
)

app.include_router(findings_router)
app.include_router(reports_router)
@app.get("/")
def root():
    return {
        "message": "Secure CI/CD Pipeline Backend is running",
        "status": "online"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "Secure CI/CD Backend"
    }


@app.get("/database/health")
def database_health():
    try:
        test_database_connection()

        with engine.connect() as connection:
            result = connection.execute(text("SELECT current_database()"))
            database_name = result.scalar()

        return {
            "status": "connected",
            "database": database_name
        }

    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Database connection failed"
        )
