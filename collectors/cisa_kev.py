"""
Collector: CISA Known Exploited Vulnerabilities (KEV)
Source  : https://www.cisa.gov/known-exploited-vulnerabilities-catalog
API URL : https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
No API key required.
"""
from __future__ import annotations

from datetime import datetime, timezone

from .base import BaseCollector, cvss_to_severity


class CisaKevCollector(BaseCollector):
    SOURCE_NAME = "CISA_KEV"
    SOURCE_URL  = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
    FEED_URL    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    async def collect(self) -> None:
        self.log.info("Fetching CISA KEV feed …")
        resp = await self._get(self.FEED_URL, timeout=60)
        data = resp.json()

        vulnerabilities = data.get("vulnerabilities", [])
        self.log.info("Processing %d CISA KEV entries", len(vulnerabilities))

        for entry in vulnerabilities:
            cve_id = entry.get("cveID", "")
            if not cve_id:
                continue

            # Parse dates
            date_added = self._parse_date(entry.get("dateAdded"))
            due_date   = self._parse_date(entry.get("dueDate"))

            threat_data = {
                "external_id":      cve_id,
                "title":            f"[CISA KEV] {cve_id}: {entry.get('vulnerabilityName', '')}",
                "description":      (
                    f"{entry.get('shortDescription', '')}\n\n"
                    f"Required Action: {entry.get('requiredAction', 'N/A')}\n"
                    f"Due Date: {due_date.isoformat() if due_date else 'N/A'}"
                ),
                "source_url":       f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                "severity":         "HIGH",           # KEV = actively exploited → always HIGH+
                "cve_id":           cve_id,
                "threat_type":      "vulnerability",
                "affected_vendors": [entry.get("vendorProject", "")],
                "affected_products":[entry.get("product", "")],
                "is_actively_exploited": True,
                "published_at":     date_added,
                "tags":             ["kev", "actively-exploited", entry.get("requiredAction", "")[:50]],
                "raw_data":         entry,
            }
            threat = await self.upsert_threat(threat_data)

            # IOC: CVE identifier
            ioc = await self.upsert_ioc(
                ioc_type="cve",
                value=cve_id,
                confidence=95,
                threat_level="HIGH",
                malware_family=entry.get("vulnerabilityName", ""),
                tags=["kev", "actively-exploited"],
                description=entry.get("shortDescription", ""),
            )
            await self.link_threat_ioc(threat, ioc)

    # ── helpers ──────────────────────────────────────────────
    @staticmethod
    def _parse_date(s: str | None) -> datetime | None:
        if not s:
            return None
        try:
            return datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            return None
