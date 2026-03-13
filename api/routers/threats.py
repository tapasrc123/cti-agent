"""
Threats API Router
GET /api/threats        — paginated list with filters
GET /api/threats/{id}   — single threat detail
GET /api/threats/stats  — summary statistics
GET /api/export/threats.csv — CSV export
"""

import csv
import io
from datetime import datetime, timedelta, timezone
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func, select, desc, and_
from sqlalchemy.ext.asyncio import AsyncSession

from api.rate_limiter import limiter
from config.settings import settings
from storage.database import get_db
from storage.models import Threat

router = APIRouter()
RATE = f"{settings.rate_limit_per_minute}/minute"


# ── Paginated list ────────────────────────────────────────────
@router.get("/threats", summary="List Threats")
@limiter.limit(RATE)
async def list_threats(
    request: Request,
    page:     int   = Query(1, ge=1, description="Page number"),
    size:     int   = Query(20, ge=1, le=200, description="Items per page"),
    severity: Optional[str] = Query(None, description="CRITICAL|HIGH|MEDIUM|LOW|INFO"),
    source:   Optional[str] = Query(None, description="Source name e.g. CISA_KEV"),
    threat_type: Optional[str] = Query(None, description="vulnerability|malware|phishing …"),
    cve:      Optional[str] = Query(None, description="Filter by CVE ID"),
    q:        Optional[str] = Query(None, description="Text search in title/description"),
    active_exploit: Optional[bool] = Query(None, description="Filter actively exploited"),
    days:     Optional[int] = Query(None, ge=1, le=365, description="Collected in last N days"),
    db: AsyncSession = Depends(get_db),
):
    filters = []
    if severity:
        filters.append(Threat.severity == severity.upper())
    if source:
        filters.append(Threat.source == source.upper())
    if threat_type:
        filters.append(Threat.threat_type == threat_type.lower())
    if cve:
        filters.append(Threat.cve_id.ilike(f"%{cve}%"))
    if active_exploit is not None:
        filters.append(Threat.is_actively_exploited == active_exploit)
    if days:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        filters.append(Threat.collected_at >= cutoff)
    if q:
        filters.append(
            Threat.title.ilike(f"%{q}%") | Threat.description.ilike(f"%{q}%")
        )

    count_stmt = select(func.count(Threat.id)).where(*filters) if filters else select(func.count(Threat.id))
    total = (await db.execute(count_stmt)).scalar_one()

    stmt = (
        select(Threat)
        .where(*filters)
        .order_by(desc(Threat.collected_at))
        .offset((page - 1) * size)
        .limit(size)
    )
    threats = (await db.execute(stmt)).scalars().all()

    return Response(
        content=_serialize_threats(threats, total, page, size),
        media_type="application/json",
        headers={
            "X-Total-Count": str(total),
            "X-Page": str(page),
            "X-Page-Size": str(size),
        },
    )


# ── Single threat ────────────────────────────────────────────
@router.get("/threats/stats", summary="Threat Statistics")
@limiter.limit(RATE)
async def threat_stats(request: Request, db: AsyncSession = Depends(get_db)):
    from sqlalchemy import case

    # Severity breakdown
    sev_rows = (await db.execute(
        select(Threat.severity, func.count(Threat.id).label("count"))
        .group_by(Threat.severity)
    )).all()

    # Source breakdown
    src_rows = (await db.execute(
        select(Threat.source, func.count(Threat.id).label("count"))
        .group_by(Threat.source)
    )).all()

    # Type breakdown
    type_rows = (await db.execute(
        select(Threat.threat_type, func.count(Threat.id).label("count"))
        .group_by(Threat.threat_type)
        .limit(10)
    )).all()

    # Trend (last 7 days)
    from sqlalchemy import cast, Date
    trend_rows = (await db.execute(
        select(
            cast(Threat.collected_at, Date).label("day"),
            func.count(Threat.id).label("count")
        )
        .where(Threat.collected_at >= datetime.now(timezone.utc) - timedelta(days=7))
        .group_by(cast(Threat.collected_at, Date))
        .order_by(cast(Threat.collected_at, Date))
    )).all()

    total = (await db.execute(select(func.count(Threat.id)))).scalar_one()
    active_exploited = (await db.execute(
        select(func.count(Threat.id)).where(Threat.is_actively_exploited == True)
    )).scalar_one()

    return {
        "total_threats": total,
        "actively_exploited": active_exploited,
        "by_severity":  {r.severity: r.count for r in sev_rows},
        "by_source":    {r.source: r.count for r in src_rows},
        "by_type":      {r.threat_type: r.count for r in type_rows},
        "trend_7d":     [{"date": str(r.day), "count": r.count} for r in trend_rows],
    }


@router.get("/threats/{threat_id}", summary="Get Threat Detail")
@limiter.limit(RATE)
async def get_threat(request: Request, threat_id: UUID, db: AsyncSession = Depends(get_db)):
    stmt  = select(Threat).where(Threat.id == threat_id)
    threat = (await db.execute(stmt)).scalar_one_or_none()
    if not threat:
        raise HTTPException(status_code=404, detail="Threat not found")
    return _threat_dict(threat, include_iocs=True)


# ── CSV Export ────────────────────────────────────────────────
@router.get("/export/threats.csv", summary="Export Threats as CSV")
@limiter.limit(RATE)
async def export_threats_csv(
    request: Request,
    severity: Optional[str] = Query(None),
    days: int = Query(7, ge=1, le=90),
    db: AsyncSession = Depends(get_db),
):
    filters = [Threat.collected_at >= datetime.now(timezone.utc) - timedelta(days=days)]
    if severity:
        filters.append(Threat.severity == severity.upper())

    stmt = select(Threat).where(*filters).order_by(desc(Threat.collected_at)).limit(10_000)
    threats = (await db.execute(stmt)).scalars().all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "id", "cve_id", "title", "severity", "cvss_score",
        "source", "threat_type", "is_actively_exploited",
        "published_at", "collected_at", "source_url",
    ])
    for t in threats:
        writer.writerow([
            str(t.id), t.cve_id or "", t.title or "", t.severity or "",
            t.cvss_score or "", t.source or "", t.threat_type or "",
            t.is_actively_exploited, t.published_at, t.collected_at, t.source_url or "",
        ])

    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=threats.csv"},
    )


# ── Serialisation helpers ────────────────────────────────────
def _threat_dict(t: Threat, include_iocs: bool = False) -> dict:
    d = {
        "id":                    str(t.id),
        "external_id":           t.external_id,
        "title":                 t.title,
        "description":           t.description,
        "source":                t.source,
        "source_url":            t.source_url,
        "severity":              t.severity,
        "cvss_score":            t.cvss_score,
        "cvss_vector":           t.cvss_vector,
        "epss_score":            t.epss_score,
        "cve_id":                t.cve_id,
        "cwe_id":                t.cwe_id,
        "threat_type":           t.threat_type,
        "is_actively_exploited": t.is_actively_exploited,
        "affected_vendors":      t.affected_vendors or [],
        "affected_products":     t.affected_products or [],
        "tags":                  t.tags or [],
        "mitre_tactics":         t.mitre_tactics or [],
        "mitre_techniques":      t.mitre_techniques or [],
        "stix_id":               t.stix_id,
        "published_at":          t.published_at.isoformat() if t.published_at else None,
        "collected_at":          t.collected_at.isoformat() if t.collected_at else None,
    }
    if include_iocs:
        d["iocs"] = [
            {
                "id": str(i.id), "type": i.ioc_type, "value": i.value,
                "confidence": i.confidence, "threat_level": i.threat_level,
            }
            for i in (t.iocs or [])
        ]
    return d


import json

def _serialize_threats(threats, total, page, size) -> str:
    return json.dumps({
        "total": total,
        "page": page,
        "page_size": size,
        "pages": (total + size - 1) // size,
        "data": [_threat_dict(t) for t in threats],
    })
