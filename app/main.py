from fastapi import FastAPI

from app.api import admin, traffic
from app.core.config import get_settings
from app.db.init_db import init_database

settings = get_settings()
app = FastAPI(title=settings.app_name, version="1.0.0")


@app.on_event("startup")
def on_startup() -> None:
    init_database()


app.include_router(traffic.router)
app.include_router(admin.router)


@app.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "ok", "environment": settings.environment}
