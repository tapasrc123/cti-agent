"""
Collector: AlienVault OTX (Open Threat Exchange)
Source  : https://otx.alienvault.com
API key required (free at https://otx.alienvault.com/api)
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from config.settings import settings
from .base import BaseCollector, cvss_to_severity

OTX_BASE  = "https://otx.alienvault.com/api/v1"
PAGE_SIZE = 50

# Map OTX indicator types → our IOC types
OTX_TYPE_MAP = {
    "IPv4":         "ip",
    "IPv6":         "ip",
    "domain":       "domain",
    "hostname":     "domain",
    "URL":          "url",
    "URI":          "url",
    "FileHash-MD5": "md5",
    "FileHash-SHA1":"sha1",
    "FileHash-SHA256": "sha256",
    "email":        "email",
    "CVE":          "cve",
    "YARA":         "yara",
}


class OtxCollector(BaseCollector):
    SOURCE_NAME = "OTX"
    SOURCE_URL  = "https://otx.alienvault.com"
    REQUIRES_API_KEY = True

    def __init__(self, db):
        super().__init__(db)
        self._headers = {}
        if settings.otx_api_key:
            self._headers["X-OTX-API-KEY"] = settings.otx_api_key

    async def collect(self) -> None:
        if not settings.otx_api_key:
            self.log.warning("OTX_API_KEY not set — skipping OTX collector")
            return

        # Fetch pulses modified in the last 2 hours (overlap for safety)
        since = datetime.now(timezone.utc) - timedelta(hours=2)
        modified_since = since.strftime("%Y-%m-%dT%H:%M:%S")

        page    = 1
        fetched = 0
        self.log.info("Fetching OTX pulses modified since %s …", modified_since)

        while True:
            resp = await self._get(
                f"{OTX_BASE}/pulses/subscribed",
                headers=self._headers,
                params={"limit": PAGE_SIZE, "page": page, "modified_since": modified_since},
                timeout=60,
            )
            body  = resp.json()
            pulses = body.get("results", [])
            if not pulses:
                break

            for pulse in pulses:
                await self._process_pulse(pulse)
                fetched += 1
                if fetched >= settings.max_iocs_per_collection // 10:
                    return

            if not body.get("next"):
                break
            page += 1
            await asyncio.sleep(0.5)

        self.log.info("OTX: processed %d pulses", fetched)

    async def _process_pulse(self, pulse: Dict[str, Any]) -> None:
        pulse_id    = pulse.get("id", "")
        name        = pulse.get("name", "Unknown OTX Pulse")
        description = pulse.get("description", "")
        tags        = pulse.get("tags", [])
        tlp         = pulse.get("tlp", "white")
        adversary   = pulse.get("adversary", "")
        malware_families = [m.get("display_name", "") for m in pulse.get("malware_families", [])]
        attack_ids  = [a.get("id", "") for a in pulse.get("attack_ids", [])]
        cves        = [c.get("name", "") for c in pulse.get("references", []) if "CVE-" in c.get("name", "")]

        # Determine severity from tags
        severity = "MEDIUM"
        if any(t.lower() in ("critical", "ransomware", "apt") for t in tags):
            severity = "HIGH"
        if adversary:
            severity = "HIGH"

        published = self._parse_date(pulse.get("created"))

        threat_data = {
            "external_id":    pulse_id,
            "title":          f"[OTX] {name}",
            "description":    description[:2000],
            "source_url":     f"https://otx.alienvault.com/pulse/{pulse_id}",
            "severity":       severity,
            "threat_type":    malware_families[0].lower() if malware_families else "threat-actor",
            "tags":           tags[:30],
            "mitre_techniques": [t for t in attack_ids if t.startswith("T")],
            "published_at":   published,
            "raw_data": {
                "adversary": adversary,
                "malware_families": malware_families,
                "tlp": tlp,
                "cves": cves,
            },
        }
        threat = await self.upsert_threat(threat_data)

        # Process IOCs (indicators)
        for ind in pulse.get("indicators", [])[:200]:
            ind_type = OTX_TYPE_MAP.get(ind.get("type", ""), None)
            value    = (ind.get("indicator") or "").strip()
            if not ind_type or not value:
                continue

            ioc = await self.upsert_ioc(
                ioc_type=ind_type,
                value=value,
                confidence=70,
                threat_level=severity,
                malware_family=", ".join(malware_families[:3]),
                tags=tags[:10],
                description=ind.get("description", "")[:500],
                mitre_techniques=[t for t in attack_ids if t.startswith("T")][:10],
            )
            await self.link_threat_ioc(threat, ioc)

    @staticmethod
    def _parse_date(s: Optional[str]) -> Optional[datetime]:
        if not s:
            return None
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
            try:
                return datetime.strptime(s[:26], fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        return None
