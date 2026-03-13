"""
Collector: Feodo Tracker (Abuse.ch)
Source: https://feodotracker.abuse.ch
C2 botnet infrastructure: IPs and ports for Emotet, Dridex, TrickBot, etc.
No API key required.

Note: The JSON feed (feodotracker.json) and domain blocklist
(domainblocklist.txt) were removed upstream.  Only the CSV
IP blocklist is still served; that is all we fetch here.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, Optional

from .base import BaseCollector

FEODO_IP_AGGRESSIVE = "https://feodotracker.abuse.ch/downloads/ipblocklist_aggressive.csv"
FEODO_IP_STANDARD   = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"


class FeodoTrackerCollector(BaseCollector):
    SOURCE_NAME = "FEODO_TRACKER"
    SOURCE_URL  = "https://feodotracker.abuse.ch"

    async def collect(self) -> None:
        await self._collect_csv()

    async def _collect_csv(self) -> None:
        """Fetch the aggressive IP blocklist CSV and upsert C2 IOCs.

        CSV columns (quoted): first_seen_utc, dst_ip, dst_port,
                              c2_status, last_online, malware
        """
        self.log.info("Fetching Feodo Tracker IP blocklist (CSV) …")
        try:
            resp = await self._get(FEODO_IP_AGGRESSIVE, timeout=30)
        except Exception as exc:
            self.log.warning(
                "Feodo aggressive CSV failed, trying standard: %s", exc
            )
            try:
                resp = await self._get(FEODO_IP_STANDARD, timeout=30)
            except Exception as exc2:
                self.log.error("Feodo Tracker unavailable: %s", exc2)
                return

        import csv, io

        # One threat record per malware family, created lazily
        family_threats: Dict[str, object] = {}
        count = 0

        reader = csv.reader(io.StringIO(resp.text))
        for parts in reader:
            # Skip comment lines and the header row
            if not parts or parts[0].startswith("#"):
                continue
            if parts[0].strip('"').lower() in ("first_seen_utc", "first_seen"):
                continue  # header row
            if len(parts) < 6:
                continue

            first_seen_str  = parts[0].strip().strip('"')
            ip              = parts[1].strip().strip('"')
            port            = parts[2].strip().strip('"')
            # parts[3] = c2_status (online/offline) — not stored
            last_online_str = parts[4].strip().strip('"')
            malware         = parts[5].strip().strip('"') or "Unknown"

            if not ip:
                continue

            first_seen  = self._parse_date(first_seen_str)
            last_online = self._parse_date(last_online_str)

            # Create one threat per malware family (deduped)
            if malware not in family_threats:
                family_threats[malware] = await self.upsert_threat({
                    "external_id":  f"feodo-{malware.lower()}",
                    "title":        f"[Feodo] {malware} Botnet C2 Infrastructure",
                    "description":  (
                        f"Active command-and-control infrastructure for the "
                        f"{malware} botnet, tracked by Feodo Tracker (abuse.ch)."
                    ),
                    "source_url":   self.SOURCE_URL,
                    "severity":     "CRITICAL",
                    "threat_type":  "botnet",
                    "tags":         ["feodo", "c2", "botnet", malware.lower()],
                    "published_at": first_seen,
                })

            threat = family_threats[malware]

            ioc = await self.upsert_ioc(
                ioc_type="ip",
                value=ip,
                confidence=90,
                threat_level="HIGH",
                threat_category="c2",
                malware_family=malware,
                tags=["feodo", "c2", malware.lower()],
                description=(
                    f"Feodo C2 IP | {malware} | Port {port} | "
                    f"First seen: {first_seen_str}"
                ),
                first_seen=first_seen,
                last_seen=last_online,
            )
            await self.link_threat_ioc(threat, ioc)
            count += 1

        self.log.info("Feodo Tracker: %d C2 IPs across %d families",
                      count, len(family_threats))

    @staticmethod
    def _parse_date(s: Optional[str]) -> Optional[datetime]:
        if not s:
            return None
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
            try:
                return datetime.strptime(s[:19], fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        return None
