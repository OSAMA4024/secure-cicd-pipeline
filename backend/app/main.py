from fastapi import FastAPI

app = FastAPI(
    title="Secure CI/CD Pipeline API",
    description="Backend API for security scanning, policy gates, and risk scoring.",
    version="1.0.0",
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
