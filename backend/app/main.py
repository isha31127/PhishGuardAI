from pathlib import Path
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from app.api.router import router
from app.db.database import init_db

app = FastAPI(title="PhishGuard AI", version="0.1.0")
app.include_router(router, prefix="/api/v1")

@app.on_event("startup")
def startup():
    init_db()

frontend = Path(__file__).resolve().parents[2] / "frontend"
app.mount("/", StaticFiles(directory=frontend, html=True), name="frontend")
