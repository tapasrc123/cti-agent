"""
Public plain-text IOC feed endpoints — no rate limiting, browser-friendly.

Designed to be consumed directly by firewalls, SIEMs, EDRs, and scripts.

  GET /feeds/ips.txt       — malicious IP addresses
  GET /feeds/domains.txt   — malicious domains / hostnames
  GET /feeds/urls.txt      — phishing / malware URLs
  GET /feeds/hashes.txt    — malware SHA-256 file hashes
  GET /feeds/md5.txt       — malware MD5 hashes
  GET /feeds/sha1.txt      — malware SHA-1 hashes
  GET /feeds/cves.txt      — CVE identifiers
  GET /feeds/emails.txt    — malicious email addresses
  GET /feeds/{type}        — any IOC type (strip .txt if present)

Query parameters:
  ?min_level=HIGH    — minimum threat level (CRITICAL|HIGH|MEDIUM|LOW, default HIGH)
  ?days=N            — restrict to last N days (default: ioc_retention_days or all-time)

Response: text/plain, one value per line.  A short comment header (lines
starting with #) describes the feed metadata; strip with grep -v '^#'.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import PlainTextResponse
from sqlalchemy import select, desc
from sqlalchemy.ext.asyncio import AsyncSession

from config.settings import settings
from storage.database import get_db
from storage.models import IOC

router = APIRouter()

# Severity ordering for "minimum level" filtering
_LEVEL_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

# Friendly URL aliases  →  canonical ioc_type value stored in DB
_ALIASES: dict[str, str] = {
    "ips":     "ip",
    "ip":      "ip",
    "domains": "domain",
    "domain":  "domain",
    "urls":    "url",
    "url":     "url",
    "hashes":  "sha256",
    "sha256":  "sha256",
    "md5":     "md5",
    "sha1":    "sha1",
    "emails":  "email",
    "email":   "email",
    "cves":    "cve",
    "cve":     "cve",
    "yara":    "yara",
}


async def _build_feed(
    db: AsyncSession,
    raw_type: str,
    min_level: str,
    days: Optional[int],
) -> PlainTextResponse:
    """Core feed builder — called by every route handler."""

    # Strip ".txt" suffix if the client passed it in the path parameter
    type_key = raw_type.lower().removesuffix(".txt")
    resolved = _ALIASES.get(type_key)

    if not resolved:
        known = ", ".join(sorted(set(_ALIASES.keys())))
        return PlainTextResponse(
            content=f"# Unknown IOC type: {type_key!r}\n# Valid types: {known}\n",
            media_type="text/plain; charset=utf-8",
        )

    # Build severity filter
    min_score = _LEVEL_ORDER.get(min_level.upper(), _LEVEL_ORDER["HIGH"])
    allowed   = [k for k, v in _LEVEL_ORDER.items() if v >= min_score]

    filters = [
        IOC.ioc_type   == resolved,
        IOC.is_active  == True,
        IOC.threat_level.in_(allowed),
    ]

    # Time window: explicit ?days= overrides the global retention setting
    window_label: str
    if days:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        filters.append(IOC.last_seen >= cutoff)
        window_label = f"last {days} day(s)"
    elif settings.ioc_retention_days:
        cutoff = datetime.now(timezone.utc) - timedelta(days=settings.ioc_retention_days)
        filters.append(IOC.last_seen >= cutoff)
        window_label = f"last {settings.ioc_retention_days} day(s) (IOC_RETENTION_DAYS)"
    else:
        window_label = "all time"

    rows = (await db.execute(
        select(IOC.value)
        .where(*filters)
        .order_by(desc(IOC.confidence), desc(IOC.last_seen))
        .limit(500_000)
    )).scalars().all()

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    header = (
        f"# CTI Agent — {resolved.upper()} feed\n"
        f"# Generated : {generated}\n"
        f"# Min level : {min_level.upper()}\n"
        f"# Window    : {window_label}\n"
        f"# Count     : {len(rows)}\n"
        f"# One {resolved} per line. Lines starting with # are comments.\n"
        f"#\n"
    )
    body    = "\n".join(rows)
    content = header + body + ("\n" if rows else "")

    return PlainTextResponse(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={
            "Cache-Control": "max-age=300, public",
            "X-IOC-Count":   str(len(rows)),
            "X-IOC-Type":    resolved,
        },
    )


# ── Dedicated shortcut routes (clean bookmark-able URLs) ─────

@router.get("/feeds/ips.txt",     summary="Malicious IP blocklist",     tags=["Feeds"])
@router.get("/feeds/ips",         include_in_schema=False)
async def feed_ips(
    min_level: str       = Query("HIGH", description="CRITICAL|HIGH|MEDIUM|LOW"),
    days:      Optional[int] = Query(None, ge=1, le=3650),
    db: AsyncSession     = Depends(get_db),
) -> PlainTextResponse:
    return await _build_feed(db, "ip", min_level, days)


@router.get("/feeds/domains.txt", summary="Malicious domain list",      tags=["Feeds"])
@router.get("/feeds/domains",     include_in_schema=False)
async def feed_domains(
    min_level: str       = Query("HIGH", description="CRITICAL|HIGH|MEDIUM|LOW"),
    days:      Optional[int] = Query(None, ge=1, le=3650),
    db: AsyncSession     = Depends(get_db),
) -> PlainTextResponse:
    return await _build_feed(db, "domain", min_level, days)


@router.get("/feeds/urls.txt",    summary="Malicious / phishing URL list", tags=["Feeds"])
@router.get("/feeds/urls",        include_in_schema=False)
async def feed_urls(
    min_level: str       = Query("HIGH", description="CRITICAL|HIGH|MEDIUM|LOW"),
    days:      Optional[int] = Query(None, ge=1, le=3650),
    db: AsyncSession     = Depends(get_db),
) -> PlainTextResponse:
    return await _build_feed(db, "url", min_level, days)


@router.get("/feeds/hashes.txt",  summary="Malware SHA-256 hash list",  tags=["Feeds"])
@router.get("/feeds/hashes",      include_in_schema=False)
async def feed_hashes(
    min_level: str       = Query("HIGH", description="CRITICAL|HIGH|MEDIUM|LOW"),
    days:      Optional[int] = Query(None, ge=1, le=3650),
    db: AsyncSession     = Depends(get_db),
) -> PlainTextResponse:
    return await _build_feed(db, "sha256", min_level, days)


# ── Generic catch-all ─────────────────────────────────────────

@router.get("/feeds/{ioc_type}",  summary="Generic IOC feed (any type)", tags=["Feeds"])
async def feed_generic(
    ioc_type:  str,
    min_level: str       = Query("HIGH", description="CRITICAL|HIGH|MEDIUM|LOW"),
    days:      Optional[int] = Query(None, ge=1, le=3650),
    db: AsyncSession     = Depends(get_db),
) -> PlainTextResponse:
    """Fetch any IOC type.  Append **.txt** or omit — both work.

    **Examples:**
    - `/feeds/ips.txt`
    - `/feeds/md5`
    - `/feeds/cves.txt?min_level=CRITICAL`
    - `/feeds/domains.txt?days=7&min_level=HIGH`
    """
    return await _build_feed(db, ioc_type, min_level, days)
