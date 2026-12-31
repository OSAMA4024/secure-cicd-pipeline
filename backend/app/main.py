from app.api.findings import router as findings_router
from app.api.reports import router as reports_router
from app.api.risk import router as risk_router
from app.api.builds import router as builds_router
from app.api.policy import router as policy_router
from app.api.releases import router as releases_router
from app.api.auth import router as auth_router
from app.api.applications import router as applications_router
from fastapi.middleware.cors import CORSMiddleware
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
app.include_router(risk_router)
app.include_router(builds_router)
app.include_router(policy_router)
app.include_router(releases_router)
app.include_router(auth_router)
app.include_router(applications_router)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8080",
        "http://127.0.0.1:8080",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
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
