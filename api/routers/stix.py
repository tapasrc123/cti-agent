"""
STIX 2.1 API Router
GET /api/stix/bundle         — Full STIX 2.1 Bundle
GET /api/stix/indicators     — STIX Indicator objects (IOCs)
GET /api/stix/vulnerabilities — STIX Vulnerability objects
GET /api/stix/ioc/{id}       — Single STIX Indicator
"""

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.rate_limiter import limiter
from config.settings import settings
from storage.database import get_db
from storage.models import IOC, Threat

router = APIRouter()
RATE = f"{settings.rate_limit_per_minute}/minute"

STIX_SPEC   = "2.1"
STIX_BUNDLE = "bundle"
NOW         = lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# ── Full Bundle ───────────────────────────────────────────────
@router.get("/stix/bundle", summary="STIX 2.1 Bundle (IOCs + Vulnerabilities)")
@limiter.limit(RATE)
async def stix_bundle(
    request: Request,
    days:    int = Query(1, ge=1, le=30, description="Data from last N days"),
    limit:   int = Query(500, ge=1, le=5000),
    db: AsyncSession = Depends(get_db),
):
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    objects: List[Dict] = []

    # Indicators (IOCs)
    iocs = (await db.execute(
        select(IOC)
        .where(IOC.last_seen >= cutoff, IOC.is_active == True)
        .order_by(desc(IOC.confidence))
        .limit(limit)
    )).scalars().all()

    for ioc in iocs:
        stix_obj = _ioc_to_indicator(ioc)
        if stix_obj:
            objects.append(stix_obj)

    # Vulnerabilities (from Threats with CVE IDs)
    threats = (await db.execute(
        select(Threat)
        .where(
            Threat.cve_id.isnot(None),
            Threat.collected_at >= cutoff,
        )
        .order_by(desc(Threat.cvss_score))
        .limit(500)
    )).scalars().all()

    for threat in threats:
        stix_obj = _threat_to_vulnerability(threat)
        if stix_obj:
            objects.append(stix_obj)

    bundle = {
        "type":    STIX_BUNDLE,
        "id":      f"bundle--{uuid4()}",
        "spec_version": STIX_SPEC,
        "created": NOW(),
        "objects": objects,
    }

    return Response(
        content=json.dumps(bundle),
        media_type="application/stix+json; version=2.1",
        headers={
            "X-STIX-Version": "2.1",
            "X-Object-Count": str(len(objects)),
        },
    )


# ── Indicators (IOC list) ─────────────────────────────────────
@router.get("/stix/indicators", summary="STIX Indicator objects")
@limiter.limit(RATE)
async def stix_indicators(
    request: Request,
    ioc_type: Optional[str] = Query(None),
    threat_level: Optional[str] = Query(None),
    days: int = Query(1, ge=1, le=30),
    page: int = Query(1, ge=1),
    size: int = Query(200, ge=1, le=1000),
    db: AsyncSession = Depends(get_db),
):
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    filters = [IOC.last_seen >= cutoff, IOC.is_active == True]
    if ioc_type:
        filters.append(IOC.ioc_type == ioc_type.lower())
    if threat_level:
        filters.append(IOC.threat_level == threat_level.upper())

    iocs = (await db.execute(
        select(IOC).where(*filters)
        .order_by(desc(IOC.confidence))
        .offset((page - 1) * size)
        .limit(size)
    )).scalars().all()

    objects = [o for i in iocs if (o := _ioc_to_indicator(i)) is not None]

    return Response(
        content=json.dumps({"type": STIX_BUNDLE, "id": f"bundle--{uuid4()}",
                            "spec_version": STIX_SPEC, "objects": objects}),
        media_type="application/stix+json; version=2.1",
    )


# ── Single STIX Indicator ─────────────────────────────────────
@router.get("/stix/ioc/{ioc_id}", summary="Single STIX Indicator")
@limiter.limit(RATE)
async def stix_single_indicator(
    request: Request, ioc_id: UUID, db: AsyncSession = Depends(get_db)
):
    ioc = (await db.execute(select(IOC).where(IOC.id == ioc_id))).scalar_one_or_none()
    if not ioc:
        raise HTTPException(404, detail="IOC not found")
    obj = _ioc_to_indicator(ioc)
    if not obj:
        raise HTTPException(422, detail="Cannot represent this IOC type as STIX indicator")
    return obj


# ── Vulnerabilities ───────────────────────────────────────────
@router.get("/stix/vulnerabilities", summary="STIX Vulnerability objects")
@limiter.limit(RATE)
async def stix_vulnerabilities(
    request: Request,
    days: int = Query(7, ge=1, le=90),
    severity: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
):
    filters = [Threat.cve_id.isnot(None),
               Threat.collected_at >= datetime.now(timezone.utc) - timedelta(days=days)]
    if severity:
        filters.append(Threat.severity == severity.upper())

    threats = (await db.execute(
        select(Threat).where(*filters)
        .order_by(desc(Threat.cvss_score))
        .limit(500)
    )).scalars().all()

    objects = [o for t in threats if (o := _threat_to_vulnerability(t)) is not None]

    return Response(
        content=json.dumps({"type": STIX_BUNDLE, "id": f"bundle--{uuid4()}",
                            "spec_version": STIX_SPEC, "objects": objects}),
        media_type="application/stix+json; version=2.1",
    )


# ── STIX Conversion Helpers ───────────────────────────────────
PATTERN_TEMPLATES: Dict[str, str] = {
    "ip":     "[ipv4-addr:value = '{value}']",
    "domain": "[domain-name:value = '{value}']",
    "url":    "[url:value = '{value}']",
    "sha256": "[file:hashes.SHA-256 = '{value}']",
    "sha1":   "[file:hashes.SHA-1 = '{value}']",
    "md5":    "[file:hashes.MD5 = '{value}']",
    "email":  "[email-addr:value = '{value}']",
    "cve":    "[vulnerability:name = '{value}']",
}

SEVERITY_CONFIDENCE: Dict[str, int] = {
    "CRITICAL": 95, "HIGH": 80, "MEDIUM": 60, "LOW": 40
}


def _ioc_to_indicator(ioc: IOC) -> Optional[Dict]:
    template = PATTERN_TEMPLATES.get(ioc.ioc_type)
    if not template:
        return None

    escaped_value = ioc.value.replace("'", "\\'")
    pattern = template.format(value=escaped_value)

    ts = ioc.first_seen.strftime("%Y-%m-%dT%H:%M:%S.000Z") if ioc.first_seen else NOW()
    ts_mod = ioc.last_seen.strftime("%Y-%m-%dT%H:%M:%S.000Z") if ioc.last_seen else NOW()

    labels = []
    if ioc.malware_family:
        labels.append(f"malware:{ioc.malware_family.lower().replace(' ', '-')[:30]}")
    if ioc.threat_category:
        labels.append(ioc.threat_category.lower().replace(" ", "-")[:30])
    labels += [t.lower().replace(" ", "-")[:30] for t in (ioc.tags or [])[:3]]
    labels = labels or ["malicious-activity"]

    return {
        "type":             "indicator",
        "spec_version":     STIX_SPEC,
        "id":               ioc.stix_id or f"indicator--{uuid4()}",
        "created":          ts,
        "modified":         ts_mod,
        "name":             f"{ioc.ioc_type.upper()} IOC: {ioc.value[:100]}",
        "description":      ioc.description or f"{ioc.ioc_type} indicator from {ioc.source}",
        "pattern":          pattern,
        "pattern_type":     "stix",
        "pattern_version":  STIX_SPEC,
        "valid_from":       ts,
        "labels":           labels[:10],
        "confidence":       ioc.confidence or 50,
        "external_references": _ioc_external_refs(ioc),
        "extensions": {
            "x-cti-agent": {
                "source":       ioc.source,
                "threat_level": ioc.threat_level,
                "malware_family": ioc.malware_family,
                "geo_country":  ioc.geo_country,
                "asn":          ioc.asn,
                "vt_score":     ioc.vt_score,
                "mitre_techniques": ioc.mitre_techniques or [],
            }
        },
    }


def _threat_to_vulnerability(threat: Threat) -> Optional[Dict]:
    if not threat.cve_id:
        return None
    ts = threat.published_at.strftime("%Y-%m-%dT%H:%M:%S.000Z") if threat.published_at else NOW()
    return {
        "type":         "vulnerability",
        "spec_version": STIX_SPEC,
        "id":           threat.stix_id or f"vulnerability--{uuid4()}",
        "created":      ts,
        "modified":     ts,
        "name":         threat.cve_id,
        "description":  (threat.description or "")[:2000],
        "labels":       ["vulnerability"],
        "confidence":   90 if threat.is_actively_exploited else 70,
        "external_references": [
            {
                "source_name": "cve",
                "url":         f"https://nvd.nist.gov/vuln/detail/{threat.cve_id}",
                "external_id": threat.cve_id,
            }
        ],
        "extensions": {
            "x-cti-agent": {
                "severity":    threat.severity,
                "cvss_score":  threat.cvss_score,
                "is_actively_exploited": threat.is_actively_exploited,
                "source":      threat.source,
                "mitre_techniques": threat.mitre_techniques or [],
            }
        },
    }


def _ioc_external_refs(ioc: IOC) -> List[Dict]:
    refs = []
    if ioc.vt_permalink:
        refs.append({"source_name": "virustotal", "url": ioc.vt_permalink})
    return refs
