"""
CTI Agent - FastAPI Application Factory
"""

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

from config.settings import settings
from storage.database import init_db
from .rate_limiter import limiter, rate_limit_exceeded_handler
from .routers import health, threats, iocs, stix, taxii, dashboard, feeds

log = logging.getLogger(__name__)

BASE_DIR = Path(__file__).parent.parent


def make_lifespan(run_initial_collection: bool = False):
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        """Startup + shutdown lifecycle."""
        import asyncio
        log.info("CTI Agent starting up …")
        await init_db()
        if run_initial_collection:
            from scheduler.scheduler import run_collection_cycle
            asyncio.create_task(run_collection_cycle())
        yield
        log.info("CTI Agent shutting down …")
    return lifespan


def create_app(run_initial_collection: bool = False) -> FastAPI:
    rate_info = (
        f"**Rate limit:** {settings.rate_limit_per_minute} req/min per IP"
        if settings.rate_limit_enabled else
        "**Rate limit:** disabled"
    )
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "## Cyber Threat Intelligence Agent API\n\n"
            "Aggregates IOCs and threat intelligence from CISA KEV, NVD, OTX, "
            "Abuse.ch, MITRE ATT&CK, PhishTank, Feodo Tracker, and more.\n\n"
            f"{rate_info}\n\n"
            "**Formats:** JSON, CSV, STIX 2.1, TAXII 2.1, plain-text feeds"
        ),
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=make_lifespan(run_initial_collection),
    )

    # ── State + Rate Limiting (optional) ─────────────────────
    app.state.limiter = limiter
    if settings.rate_limit_enabled:
        app.add_middleware(SlowAPIMiddleware)
        app.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)
    else:
        log.info("Rate limiting DISABLED (RATE_LIMIT_ENABLED=false)")

    # ── Middleware ────────────────────────────────────────────
    app.add_middleware(GZipMiddleware, minimum_size=1000)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["GET", "HEAD", "OPTIONS"],
        allow_headers=["*"],
        expose_headers=[
            "X-Total-Count", "X-Page", "X-Page-Size",
            "X-RateLimit-Limit", "X-RateLimit-Remaining",
        ],
    )

    # ── Exception Handlers ────────────────────────────────────
    @app.exception_handler(404)
    async def not_found(request: Request, exc):
        return JSONResponse(status_code=404, content={"error": "not_found", "path": str(request.url.path)})

    @app.exception_handler(500)
    async def server_error(request: Request, exc):
        log.error("Unhandled exception: %s", exc, exc_info=True)
        return JSONResponse(status_code=500, content={"error": "internal_server_error"})

    # ── Static Files & Templates ──────────────────────────────
    static_path = BASE_DIR / "dashboard" / "static"
    if static_path.exists():
        app.mount("/static", StaticFiles(directory=str(static_path)), name="static")

    # ── Routers ───────────────────────────────────────────────
    app.include_router(health.router,     prefix="",         tags=["Health"])
    app.include_router(dashboard.router,  prefix="",         tags=["Dashboard"])
    app.include_router(feeds.router,      prefix="",         tags=["Feeds"])
    app.include_router(threats.router,    prefix="/api",     tags=["Threats"])
    app.include_router(iocs.router,       prefix="/api",     tags=["IOCs"])
    app.include_router(stix.router,       prefix="/api",     tags=["STIX 2.1"])
    app.include_router(taxii.router,      prefix="/taxii",   tags=["TAXII 2.1"])

    return app
