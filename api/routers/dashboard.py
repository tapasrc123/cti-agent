"""Dashboard HTML router — serves Jinja2 templates."""

from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from storage.database import get_db
from storage.models import CollectionRun, IOC, Threat

router = APIRouter()
BASE_DIR = Path(__file__).parent.parent.parent
templates = Jinja2Templates(directory=str(BASE_DIR / "dashboard" / "templates"))

# Register custom Jinja2 filters
def _format_number(value) -> str:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return str(value)
    if n >= 1_000_000:
        return f"{n/1_000_000:.1f}M"
    if n >= 1_000:
        return f"{n/1_000:.1f}K"
    return str(n)

def _severity_badge(severity: str) -> str:
    s = (severity or "UNKNOWN").upper()
    cls = {"CRITICAL":"bg-danger","HIGH":"bg-warning text-dark","MEDIUM":"bg-info text-dark",
           "LOW":"bg-success","INFO":"bg-secondary"}.get(s, "bg-dark border border-secondary")
    return f'<span class="badge {cls}">{s}</span>'

templates.env.filters["format_number"]  = _format_number
templates.env.filters["severity_badge"] = _severity_badge
# Also expose as globals so templates can call them as functions:
# {{ severity_badge(t.severity) | safe }}  ← needs global
# {{ total | format_number }}              ← needs global
templates.env.globals["severity_badge"] = _severity_badge
templates.env.globals["format_number"]  = _format_number


@router.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
async def dashboard(request: Request, db: AsyncSession = Depends(get_db)):
    # Summary stats
    total_threats = (await db.execute(select(func.count(Threat.id)))).scalar_one()
    total_iocs    = (await db.execute(select(func.count(IOC.id)))).scalar_one()
    critical_threats = (await db.execute(
        select(func.count(Threat.id)).where(Threat.severity == "CRITICAL")
    )).scalar_one()
    active_exploited = (await db.execute(
        select(func.count(Threat.id)).where(Threat.is_actively_exploited == True)
    )).scalar_one()

    # Recent threats
    recent_threats = (await db.execute(
        select(Threat).order_by(desc(Threat.collected_at)).limit(15)
    )).scalars().all()

    # IOC type breakdown
    ioc_types = (await db.execute(
        select(IOC.ioc_type, func.count(IOC.id).label("cnt"))
        .group_by(IOC.ioc_type)
    )).all()

    # Severity breakdown
    sev_rows = (await db.execute(
        select(Threat.severity, func.count(Threat.id).label("cnt"))
        .group_by(Threat.severity)
    )).all()

    # Source breakdown
    src_rows = (await db.execute(
        select(Threat.source, func.count(Threat.id).label("cnt"))
        .group_by(Threat.source)
    )).all()

    # Recent collection runs
    runs = (await db.execute(
        select(CollectionRun).order_by(desc(CollectionRun.started_at)).limit(20)
    )).scalars().all()

    return templates.TemplateResponse("index.html", {
        "request":         request,
        "total_threats":   total_threats,
        "total_iocs":      total_iocs,
        "critical_threats":critical_threats,
        "active_exploited":active_exploited,
        "recent_threats":  recent_threats,
        "ioc_types":       {r.ioc_type: r.cnt for r in ioc_types},
        "sev_counts":      {r.severity: r.cnt for r in sev_rows},
        "src_counts":      {r.source: r.cnt for r in src_rows},
        "recent_runs":     runs,
    })


@router.get("/dashboard/threats", response_class=HTMLResponse, include_in_schema=False)
async def threats_page(request: Request, db: AsyncSession = Depends(get_db)):
    threats = (await db.execute(
        select(Threat).order_by(desc(Threat.collected_at)).limit(100)
    )).scalars().all()
    return templates.TemplateResponse("threats.html", {
        "request": request, "threats": threats
    })


@router.get("/dashboard/iocs", response_class=HTMLResponse, include_in_schema=False)
async def iocs_page(request: Request, db: AsyncSession = Depends(get_db)):
    # All known indicator types (ordered for the filter bar)
    ioc_types = ["ip", "domain", "url", "sha256", "md5", "sha1", "email", "cve", "yara"]

    # Per-type total counts (used for filter button badges)
    count_rows = (await db.execute(
        select(IOC.ioc_type, func.count(IOC.id).label("cnt"))
        .group_by(IOC.ioc_type)
    )).all()
    ioc_counts: dict = {r.ioc_type: r.cnt for r in count_rows}

    # Fetch up to 100 IOCs per type so all indicator types are always visible
    # regardless of recency ordering (e.g. fresh Feodo IPs won't crowd out CVEs).
    all_iocs: list = []
    for ioc_type in ioc_types:
        if ioc_counts.get(ioc_type, 0) == 0:
            continue  # skip DB round-trip for empty types
        batch = (await db.execute(
            select(IOC)
            .where(IOC.ioc_type == ioc_type)
            .order_by(desc(IOC.last_seen))
            .limit(100)
        )).scalars().all()
        all_iocs.extend(batch)

    # Re-sort the combined set by last_seen descending for a coherent table
    from datetime import timezone as _tz
    all_iocs.sort(
        key=lambda x: x.last_seen or __import__("datetime").datetime.min.replace(tzinfo=_tz.utc),
        reverse=True,
    )
    return templates.TemplateResponse("iocs.html", {
        "request":    request,
        "iocs":       all_iocs,
        "ioc_counts": ioc_counts,
    })
