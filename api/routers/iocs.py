"""
IOCs API Router
GET /api/iocs           — paginated IOC list
GET /api/iocs/{id}      — single IOC detail
GET /api/iocs/search    — search by value
GET /api/export/iocs.csv
GET /api/export/iocs.txt — plain-text value list (one per line)
"""

import csv
import io
import json
from datetime import datetime, timedelta, timezone
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func, select, desc, or_
from sqlalchemy.ext.asyncio import AsyncSession

from api.rate_limiter import limiter
from config.settings import settings
from storage.database import get_db
from storage.models import IOC

router = APIRouter()
RATE = f"{settings.rate_limit_per_minute}/minute"

VALID_IOC_TYPES = {"ip", "domain", "url", "sha256", "sha1", "md5", "email", "cve", "yara"}


# ── Paginated list ────────────────────────────────────────────
@router.get("/iocs", summary="List IOCs")
@limiter.limit(RATE)
async def list_iocs(
    request: Request,
    page:     int = Query(1, ge=1),
    size:     int = Query(50, ge=1, le=1000),
    ioc_type: Optional[str] = Query(None, description="ip|domain|url|sha256|md5|sha1|email|cve"),
    threat_level: Optional[str] = Query(None, description="CRITICAL|HIGH|MEDIUM|LOW"),
    source:   Optional[str] = Query(None),
    active:   Optional[bool] = Query(None, description="Filter active IOCs"),
    malware_family: Optional[str] = Query(None),
    days:     Optional[int] = Query(None, ge=1, le=365),
    q:        Optional[str] = Query(None, description="Search IOC value"),
    db: AsyncSession = Depends(get_db),
):
    filters = []
    if ioc_type:
        filters.append(IOC.ioc_type == ioc_type.lower())
    if threat_level:
        filters.append(IOC.threat_level == threat_level.upper())
    if source:
        filters.append(IOC.source == source.upper())
    if active is not None:
        filters.append(IOC.is_active == active)
    if malware_family:
        filters.append(IOC.malware_family.ilike(f"%{malware_family}%"))
    if days:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        filters.append(IOC.last_seen >= cutoff)
    if q:
        filters.append(IOC.value.ilike(f"%{q}%"))

    total = (await db.execute(
        select(func.count(IOC.id)).where(*filters) if filters
        else select(func.count(IOC.id))
    )).scalar_one()

    stmt = (
        select(IOC)
        .where(*filters)
        .order_by(desc(IOC.last_seen))
        .offset((page - 1) * size)
        .limit(size)
    )
    iocs = (await db.execute(stmt)).scalars().all()

    return Response(
        content=json.dumps({
            "total": total,
            "page": page,
            "page_size": size,
            "pages": (total + size - 1) // size,
            "data": [_ioc_dict(i) for i in iocs],
        }),
        media_type="application/json",
        headers={"X-Total-Count": str(total)},
    )


# ── IOC Stats ────────────────────────────────────────────────
@router.get("/iocs/stats", summary="IOC Statistics")
@limiter.limit(RATE)
async def ioc_stats(request: Request, db: AsyncSession = Depends(get_db)):
    type_rows = (await db.execute(
        select(IOC.ioc_type, func.count(IOC.id).label("c")).group_by(IOC.ioc_type)
    )).all()
    level_rows = (await db.execute(
        select(IOC.threat_level, func.count(IOC.id).label("c")).group_by(IOC.threat_level)
    )).all()
    source_rows = (await db.execute(
        select(IOC.source, func.count(IOC.id).label("c")).group_by(IOC.source)
    )).all()

    # Top malware families
    malware_rows = (await db.execute(
        select(IOC.malware_family, func.count(IOC.id).label("c"))
        .where(IOC.malware_family.isnot(None), IOC.malware_family != "")
        .group_by(IOC.malware_family)
        .order_by(desc("c"))
        .limit(15)
    )).all()

    total = (await db.execute(select(func.count(IOC.id)))).scalar_one()
    active = (await db.execute(
        select(func.count(IOC.id)).where(IOC.is_active == True)
    )).scalar_one()

    return {
        "total_iocs":  total,
        "active_iocs": active,
        "by_type":     {r.ioc_type: r.c for r in type_rows},
        "by_level":    {r.threat_level: r.c for r in level_rows},
        "by_source":   {r.source: r.c for r in source_rows},
        "top_malware": [{"family": r.malware_family, "count": r.c} for r in malware_rows],
    }


# ── Search ────────────────────────────────────────────────────
@router.get("/iocs/search", summary="Search IOC by value")
@limiter.limit(RATE)
async def search_ioc(
    request: Request,
    value: str = Query(..., min_length=2, description="Exact or partial IOC value"),
    db: AsyncSession = Depends(get_db),
):
    stmt = (
        select(IOC)
        .where(or_(IOC.value == value, IOC.value.ilike(f"%{value}%")))
        .order_by(desc(IOC.threat_level), desc(IOC.confidence))
        .limit(20)
    )
    iocs = (await db.execute(stmt)).scalars().all()
    return {"query": value, "results": [_ioc_dict(i) for i in iocs], "count": len(iocs)}


# ── Single IOC ────────────────────────────────────────────────
@router.get("/iocs/{ioc_id}", summary="Get IOC Detail")
@limiter.limit(RATE)
async def get_ioc(request: Request, ioc_id: UUID, db: AsyncSession = Depends(get_db)):
    stmt = select(IOC).where(IOC.id == ioc_id)
    ioc  = (await db.execute(stmt)).scalar_one_or_none()
    if not ioc:
        raise HTTPException(status_code=404, detail="IOC not found")
    return _ioc_dict(ioc, include_threats=True)


# ── CSV Export ────────────────────────────────────────────────
@router.get("/export/iocs.csv", summary="Export IOCs as CSV")
@limiter.limit(RATE)
async def export_iocs_csv(
    request: Request,
    ioc_type: Optional[str] = Query(None),
    threat_level: Optional[str] = Query(None),
    days: int = Query(1, ge=1, le=30),
    db: AsyncSession = Depends(get_db),
):
    filters = [IOC.last_seen >= datetime.now(timezone.utc) - timedelta(days=days)]
    if ioc_type:
        filters.append(IOC.ioc_type == ioc_type.lower())
    if threat_level:
        filters.append(IOC.threat_level == threat_level.upper())

    iocs = (await db.execute(
        select(IOC).where(*filters).order_by(desc(IOC.last_seen)).limit(50_000)
    )).scalars().all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "type", "value", "threat_level", "confidence", "malware_family",
        "source", "geo_country", "asn_org", "vt_score",
        "first_seen", "last_seen", "tags",
    ])
    for i in iocs:
        writer.writerow([
            i.ioc_type, i.value, i.threat_level, i.confidence,
            i.malware_family or "", i.source,
            i.geo_country or "", i.asn_org or "", i.vt_score or "",
            i.first_seen, i.last_seen,
            ",".join(i.tags or []),
        ])

    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=iocs.csv"},
    )


# ── Plain-text feed ───────────────────────────────────────────
@router.get("/export/iocs.txt", summary="Plain-text IOC value list")
@limiter.limit(RATE)
async def export_iocs_txt(
    request: Request,
    ioc_type: str = Query("ip", description="IOC type to export"),
    threat_level: str = Query("HIGH", description="Minimum threat level"),
    days: int = Query(1, ge=1, le=7),
    db: AsyncSession = Depends(get_db),
):
    level_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    min_score = level_order.get(threat_level.upper(), 2)

    filters = [
        IOC.ioc_type == ioc_type.lower(),
        IOC.last_seen >= datetime.now(timezone.utc) - timedelta(days=days),
        IOC.is_active == True,
    ]
    iocs = (await db.execute(
        select(IOC.value).where(*filters)
        .order_by(desc(IOC.confidence))
        .limit(100_000)
    )).scalars().all()

    content = "\n".join(iocs) + "\n"
    return Response(
        content=content,
        media_type="text/plain",
        headers={"Content-Disposition": f"attachment; filename={ioc_type}_blocklist.txt"},
    )


# ── Serialisation ────────────────────────────────────────────
def _ioc_dict(i: IOC, include_threats: bool = False) -> dict:
    d = {
        "id":             str(i.id),
        "type":           i.ioc_type,
        "value":          i.value,
        "source":         i.source,
        "confidence":     i.confidence,
        "threat_level":   i.threat_level,
        "malware_family": i.malware_family,
        "threat_category":i.threat_category,
        "tags":           i.tags or [],
        "mitre_techniques": i.mitre_techniques or [],
        "description":    i.description,
        "is_active":      i.is_active,
        "stix_id":        i.stix_id,
        # GeoIP
        "geo": {
            "country":      i.geo_country,
            "country_code": i.geo_country_code,
            "city":         i.geo_city,
            "lat":          i.geo_lat,
            "lon":          i.geo_lon,
            "asn":          i.asn,
            "asn_org":      i.asn_org,
        },
        # Enrichment
        "virustotal": {
            "score":     i.vt_score,
            "positives": i.vt_positives,
            "total":     i.vt_total,
            "permalink": i.vt_permalink,
        },
        "shodan": {
            "ports":     i.shodan_ports or [],
            "vulns":     i.shodan_vulns or [],
            "hostnames": i.shodan_hostnames or [],
        },
        "first_seen": i.first_seen.isoformat() if i.first_seen else None,
        "last_seen":  i.last_seen.isoformat() if i.last_seen else None,
    }
    if include_threats:
        d["threats"] = [
            {"id": str(t.id), "title": t.title, "severity": t.severity}
            for t in (i.threats or [])
        ]
    return d
