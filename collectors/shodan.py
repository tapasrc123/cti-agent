"""
Collector: Shodan InternetDB (free, no API key)
Used as an enrichment source for existing IP IOCs.
https://internetdb.shodan.io/{ip}
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional

from sqlalchemy import select

from storage.models import IOC
from .base import BaseCollector

INTERNETDB_URL = "https://internetdb.shodan.io"
BATCH_SIZE = 50
MAX_IPS = 500      # cap per collection run


class ShodanCollector(BaseCollector):
    SOURCE_NAME = "SHODAN"
    SOURCE_URL  = "https://internetdb.shodan.io"

    async def collect(self) -> None:
        """
        Enriches existing IP IOCs that have never been enriched or
        were last enriched more than 24h ago.
        """
        # Fetch un-enriched IP IOCs
        stmt = (
            select(IOC)
            .where(IOC.ioc_type == "ip", IOC.shodan_data.is_(None))
            .order_by(IOC.last_seen.desc())
            .limit(MAX_IPS)
        )
        result = await self.db.execute(stmt)
        ip_iocs: List[IOC] = result.scalars().all()

        self.log.info("Shodan: enriching %d IP IOCs …", len(ip_iocs))

        # Process in batches to avoid hammering the API
        for i in range(0, len(ip_iocs), BATCH_SIZE):
            batch = ip_iocs[i: i + BATCH_SIZE]
            tasks = [self._enrich_ip(ioc) for ioc in batch]
            await asyncio.gather(*tasks, return_exceptions=True)
            await asyncio.sleep(1.0)  # courtesy delay

    async def _enrich_ip(self, ioc: IOC) -> None:
        ip = ioc.value
        try:
            resp = await self._get(f"{INTERNETDB_URL}/{ip}", timeout=10)
            data = resp.json()
        except Exception as exc:
            self.log.debug("Shodan lookup failed for %s: %s", ip, exc)
            ioc.shodan_data = {"error": str(exc)}
            return

        if resp.status_code == 404:
            ioc.shodan_data = {"status": "not_found"}
            return

        ports    = data.get("ports", [])
        vulns    = data.get("vulns", [])
        hostnames = data.get("hostnames", [])
        tags     = data.get("tags", [])
        cpes     = data.get("cpes", [])

        ioc.shodan_ports    = ports
        ioc.shodan_vulns    = vulns
        ioc.shodan_hostnames = hostnames
        ioc.shodan_data     = data

        # Merge shodan tags
        existing_tags = ioc.tags or []
        ioc.tags = list(set(existing_tags + ["shodan-enriched"] + tags))

        # If Shodan found known CVEs on this host, elevate threat level
        if vulns:
            if ioc.threat_level not in ("CRITICAL", "HIGH"):
                ioc.threat_level = "HIGH"
            existing_tags = ioc.tags or []
            ioc.tags = list(set(existing_tags + [f"vuln:{v}" for v in vulns[:5]]))

        self.log.debug("Shodan enriched %s: %d ports, %d vulns", ip, len(ports), len(vulns))
