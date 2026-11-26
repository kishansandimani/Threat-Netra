"""Threat Netra API entry point."""

import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse

from .config import PROJECT_DIR
from .database import initialize_database
from .auth import router as auth_router
from . import neo4j_store
from .nlp import model_status
from .routes import router

FRONTEND_DIR = PROJECT_DIR / "frontend"

allowed_origins = [
    origin.strip()
    for origin in os.getenv(
        "THREAT_NETRA_CORS_ORIGINS",
        "http://localhost:5500,http://127.0.0.1:5500",
    ).split(",")
    if origin.strip()
]


@asynccontextmanager
async def lifespan(_app: FastAPI):
    initialize_database()
    neo4j_store.initialize()
    yield
    neo4j_store.close()


app = FastAPI(
    title="Threat Netra API",
    description="Threat intelligence correlation and summarization API.",
    version="0.1.0",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    # The optional separate frontend origin needs the HTTP-only session cookie.
    # Origins are explicit above; wildcard origins are not allowed with cookies.
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Content-Type", "Authorization"],
)
app.include_router(router)
app.include_router(auth_router)


@app.middleware("http")
async def open_application_access(request: Request, call_next):
    """Keep Threat Netra directly accessible and remove the login page from navigation."""
    path = request.url.path
    if request.method in {"GET", "HEAD"} and path.rstrip("/") in {"/login", "/pages/login", "/pages/login/code.html"}:
        return RedirectResponse(url="/pages/dashboard/code.html", status_code=303)
    return await call_next(request)


@app.get("/login", include_in_schema=False)
@app.get("/pages/login", include_in_schema=False)
@app.get("/pages/login/", include_in_schema=False)
@app.get("/pages/login/code.html", include_in_schema=False)
def redirect_login_page() -> RedirectResponse:
    return RedirectResponse(url="/pages/dashboard/code.html", status_code=303)


@app.get("/api/v1/health", tags=["system"])
def health_check() -> dict[str, object]:
    """Report API availability without implying that feeds are connected."""
    return {
        "status": "ok",
        "service": "Threat Netra API",
        "storage": neo4j_store.status(),
        "models": {"hugging_face_ner": model_status()},
        "feed_ingestion": "on_demand",
    }


# Serve the preserved Stitch frontend on the same origin as the API.
app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")


