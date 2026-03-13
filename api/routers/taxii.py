"""
TAXII 2.1 Server Router
Discovery:    GET /taxii/
API Root:     GET /taxii/cti/
Collections:  GET /taxii/cti/collections/
Objects:      GET /taxii/cti/collections/{id}/objects/
              GET /taxii/cti/collections/{id}/objects/{obj_id}/
Manifest:     GET /taxii/cti/collections/{id}/manifest/
"""

import json
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.rate_limiter import limiter
from api.routers.stix import _ioc_to_indicator, _threat_to_vulnerability, NOW
from config.settings import settings
from storage.database import get_db
from storage.models import IOC, Threat

router = APIRouter()
RATE = f"{settings.rate_limit_per_minute}/minute"

TAXII_MEDIA = "application/taxii+json;version=2.1"
STIX_MEDIA  = "application/stix+json;version=2.1"

# ── Pre-defined Collections ───────────────────────────────────
COLLECTIONS = {
    "indicators": {
        "id":          "364ced75-0001-4cti-0000-000000000001",
        "title":       "IOC Indicators",
        "description": "All active IOCs: IPs, domains, URLs, hashes, CVEs",
        "can_read":    True,
        "can_write":   False,
        "media_types": [STIX_MEDIA],
    },
    "vulnerabilities": {
        "id":          "364ced75-0001-4cti-0000-000000000002",
        "title":       "Vulnerabilities",
        "description": "CVE vulnerability data from CISA KEV and NVD",
        "can_read":    True,
        "can_write":   False,
        "media_types": [STIX_MEDIA],
    },
    "all": {
        "id":          "364ced75-0001-4cti-0000-000000000003",
        "title":       "All Objects",
        "description": "Combined feed: all STIX objects",
        "can_read":    True,
        "can_write":   False,
        "media_types": [STIX_MEDIA],
    },
}

COL_ID_MAP = {v["id"]: k for k, v in COLLECTIONS.items()}


def _taxii_response(data: dict) -> Response:
    return Response(content=json.dumps(data), media_type=TAXII_MEDIA)


def _stix_response(data: dict, more: bool = False, next_id: Optional[str] = None) -> Response:
    headers = {"X-TAXII-More": str(more).lower()}
    if next_id:
        headers["X-TAXII-Next"] = next_id
    return Response(content=json.dumps(data), media_type=STIX_MEDIA, headers=headers)


# ── Discovery ─────────────────────────────────────────────────
@router.get("/", summary="TAXII Discovery")
@limiter.limit(RATE)
async def taxii_discovery(request: Request):
    return _taxii_response({
        "title":       settings.taxii_title,
        "description": settings.taxii_description,
        "contact":     settings.taxii_contact,
        "default":     f"{settings.origin_url}/taxii/cti/",
        "api_roots":   [f"{settings.origin_url}/taxii/cti/"],
    })


# ── API Root ──────────────────────────────────────────────────
@router.get("/cti/", summary="TAXII API Root")
@limiter.limit(RATE)
async def taxii_api_root(request: Request):
    return _taxii_response({
        "title":        settings.taxii_title,
        "description":  settings.taxii_description,
        "versions":     ["application/taxii+json;version=2.1"],
        "max_content_length": 10_485_760,
    })


# ── Collections ───────────────────────────────────────────────
@router.get("/cti/collections/", summary="List Collections")
@limiter.limit(RATE)
async def list_collections(request: Request):
    return _taxii_response({"collections": list(COLLECTIONS.values())})


@router.get("/cti/collections/{collection_id}/", summary="Get Collection")
@limiter.limit(RATE)
async def get_collection(request: Request, collection_id: str):
    col_key = COL_ID_MAP.get(collection_id)
    if not col_key:
        raise HTTPException(404, detail="Collection not found")
    return _taxii_response(COLLECTIONS[col_key])


# ── Objects ───────────────────────────────────────────────────
@router.get("/cti/collections/{collection_id}/objects/", summary="Get Collection Objects")
@limiter.limit(RATE)
async def get_objects(
    request: Request,
    collection_id: str,
    added_after: Optional[str] = Query(None, description="ISO 8601 timestamp filter"),
    limit: int = Query(200, ge=1, le=1000),
    next_param: Optional[str] = Query(None, alias="next"),
    match_type: Optional[str] = Query(None, alias="match[type]"),
    db: AsyncSession = Depends(get_db),
):
    col_key = COL_ID_MAP.get(collection_id)
    if not col_key:
        raise HTTPException(404, detail="Collection not found")

    cutoff = datetime.now(timezone.utc) - timedelta(days=1)
    if added_after:
        try:
            cutoff = datetime.fromisoformat(added_after.replace("Z", "+00:00"))
        except ValueError:
            pass

    # Page offset from `next` token (simple int offset encoded as string)
    offset = 0
    if next_param:
        try:
            offset = int(next_param)
        except ValueError:
            pass

    objects = []

    if col_key in ("indicators", "all"):
        iocs = (await db.execute(
            select(IOC)
            .where(IOC.last_seen >= cutoff, IOC.is_active == True)
            .order_by(IOC.last_seen)
            .offset(offset)
            .limit(limit)
        )).scalars().all()
        objects += [o for i in iocs if (o := _ioc_to_indicator(i)) is not None]

    if col_key in ("vulnerabilities", "all"):
        threats = (await db.execute(
            select(Threat)
            .where(Threat.cve_id.isnot(None), Threat.collected_at >= cutoff)
            .order_by(Threat.collected_at)
            .offset(offset if col_key == "vulnerabilities" else 0)
            .limit(limit)
        )).scalars().all()
        objects += [o for t in threats if (o := _threat_to_vulnerability(t)) is not None]

    # Filter by STIX type if requested
    if match_type:
        objects = [o for o in objects if o.get("type") == match_type]

    more = len(objects) >= limit
    next_token = str(offset + limit) if more else None

    return _stix_response(
        {"type": "bundle", "id": f"bundle--{uuid4()}", "spec_version": "2.1", "objects": objects},
        more=more,
        next_id=next_token,
    )


# ── Manifest ──────────────────────────────────────────────────
@router.get("/cti/collections/{collection_id}/manifest/", summary="Collection Manifest")
@limiter.limit(RATE)
async def get_manifest(
    request: Request,
    collection_id: str,
    days: int = Query(1, ge=1, le=7),
    db: AsyncSession = Depends(get_db),
):
    col_key = COL_ID_MAP.get(collection_id)
    if not col_key:
        raise HTTPException(404, detail="Collection not found")

    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    manifest_objects = []

    if col_key in ("indicators", "all"):
        iocs = (await db.execute(
            select(IOC.stix_id, IOC.last_seen)
            .where(IOC.last_seen >= cutoff, IOC.stix_id.isnot(None))
            .order_by(desc(IOC.last_seen))
            .limit(5000)
        )).all()
        for ioc in iocs:
            if ioc.stix_id:
                manifest_objects.append({
                    "id":           ioc.stix_id,
                    "date_added":   ioc.last_seen.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                    "version":      ioc.last_seen.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                    "media_types":  [STIX_MEDIA],
                })

    return _taxii_response({"objects": manifest_objects})
