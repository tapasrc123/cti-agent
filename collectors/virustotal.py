"""
Collector: VirusTotal (free tier — 500 req/day)
Used to enrich hashes, URLs, and domains with VT scan results.
API key required (free): https://www.virustotal.com/gui/join-us
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional

from sqlalchemy import select, or_

from config.settings import settings
from storage.models import IOC
from .base import BaseCollector

VT_BASE   = "https://www.virustotal.com/api/v3"

# Free tier: 500 req/day, 4 req/min.
# With hourly collection (24 runs/day), 20 IOCs/run = 480 req/day — safely
# under the daily cap and each run finishes in ~30 s at 1.5 s spacing.
# Raise DAILY_CAP if you have a premium key with higher rate limits.
DAILY_CAP   = 50     # IOCs enriched per collection run  (was 450 → 675 s)
BATCH_DELAY = 1.5    # seconds between VT API requests


class VirusTotalCollector(BaseCollector):
    SOURCE_NAME = "VIRUSTOTAL"
    SOURCE_URL  = "https://www.virustotal.com"
    REQUIRES_API_KEY = True

    def __init__(self, db):
        super().__init__(db)
        self._headers = {}
        if settings.virustotal_api_key:
            self._headers["x-apikey"] = settings.virustotal_api_key

    async def collect(self) -> None:
        if not settings.virustotal_api_key:
            self.log.warning("VIRUSTOTAL_API_KEY not set — skipping VT enrichment")
            return

        # Fetch IOCs that haven't been VT-enriched yet
        stmt = (
            select(IOC)
            .where(
                IOC.vt_positives.is_(None),
                IOC.ioc_type.in_(["sha256", "md5", "sha1", "url", "domain", "ip"]),
            )
            .order_by(IOC.threat_level.desc(), IOC.last_seen.desc())
            .limit(DAILY_CAP)
        )
        result = await self.db.execute(stmt)
        iocs: List[IOC] = result.scalars().all()
        self.log.info("VirusTotal: enriching %d IOCs …", len(iocs))

        for idx, ioc in enumerate(iocs):
            try:
                await self._enrich(ioc)
            except Exception as exc:
                self.log.debug("VT error for %s: %s", ioc.value[:60], exc)

            if idx < len(iocs) - 1:
                await asyncio.sleep(BATCH_DELAY)

    async def _enrich(self, ioc: IOC) -> None:
        ioc_type = ioc.ioc_type
        value    = ioc.value

        if ioc_type in ("sha256", "sha1", "md5"):
            url  = f"{VT_BASE}/files/{value}"
        elif ioc_type == "url":
            import base64
            url_id = base64.urlsafe_b64encode(value.encode()).rstrip(b"=").decode()
            url = f"{VT_BASE}/urls/{url_id}"
        elif ioc_type == "domain":
            url = f"{VT_BASE}/domains/{value}"
        elif ioc_type == "ip":
            url = f"{VT_BASE}/ip_addresses/{value}"
        else:
            return

        try:
            resp = await self._get(url, headers=self._headers, timeout=20)
            if resp.status_code == 404:
                ioc.vt_score = "not_found"
                return
            data = resp.json()
        except Exception as exc:
            self.log.debug("VT request failed: %s", exc)
            return

        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

        positives = stats.get("malicious", 0) + stats.get("suspicious", 0)
        total     = sum(stats.values()) or 1

        ioc.vt_positives = positives
        ioc.vt_total     = total
        ioc.vt_score     = f"{positives}/{total}"
        ioc.vt_permalink = f"https://www.virustotal.com/gui/{'file' if ioc_type in ('sha256','sha1','md5') else ioc_type}/{value}"

        # Escalate threat level based on VT score
        ratio = positives / total
        if ratio >= 0.5:
            ioc.threat_level = "CRITICAL"
        elif ratio >= 0.2:
            if ioc.threat_level not in ("CRITICAL",):
                ioc.threat_level = "HIGH"

        # Extract malware names
        if ioc_type in ("sha256", "sha1", "md5"):
            popular_threat = attrs.get("popular_threat_classification", {})
            label = popular_threat.get("suggested_threat_label", "")
            if label and not ioc.malware_family:
                ioc.malware_family = label

        self.log.debug("VT enriched %s: %s", value[:50], ioc.vt_score)
