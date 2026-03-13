"""
Collector: MISP Public Feeds
Sources: CIRCL OSINT feed + various community MISP feeds
No API key required.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from config.settings import settings
from .base import BaseCollector

# Well-known MISP feed configurations
DEFAULT_FEEDS = [
    {
        "name":   "CIRCL OSINT Feed",
        "url":    "https://www.circl.lu/doc/misp/feed-osint/",
        "type":   "misp",
        "tags":   ["circl", "osint"],
    },
    {
        "name":   "Botvrij.eu Domain Blocklist",
        "url":    "https://www.botvrij.eu/data/feed-osint/",
        "type":   "misp",
        "tags":   ["botvrij", "domain"],
    },
    {
        "name":   "Tor Project Exit Node List",
        "url":    "https://check.torproject.org/torbulkexitlist",
        "type":   "text_ip",
        "tags":   ["tor", "anonymiser"],
    },
    {
        "name":   "IPSum Threat List",
        "url":    "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
        "type":   "text_ip",
        "tags":   ["ipsum", "malicious-ip"],
    },
    {
        "name":   "Emerging Threats Compromised IPs",
        "url":    "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "type":   "text_ip",
        "tags":   ["emerging-threats", "compromised"],
    },
    {
        "name":   "Feodo Tracker Botnet C2 IPs",
        "url":    "https://feodotracker.abuse.ch/downloads/ipblocklist_aggressive.csv",
        "type":   "csv_ip",
        "tags":   ["feodo", "c2", "botnet"],
    },
]


class MispFeedCollector(BaseCollector):
    SOURCE_NAME = "MISP_FEEDS"
    SOURCE_URL  = "https://www.misp-project.org/feeds/"

    async def collect(self) -> None:
        feeds = DEFAULT_FEEDS.copy()

        # Merge any user-configured feeds
        for user_url in settings.misp_feed_list:
            if not any(f["url"] == user_url for f in feeds):
                feeds.append({"name": user_url, "url": user_url,
                              "type": "text_ip", "tags": ["custom"]})

        # Process feeds sequentially — concurrent writes to the same
        # AsyncSession cause "Session is already flushing" errors.
        for feed in feeds:
            try:
                await self._process_feed(feed)
            except Exception as exc:
                self.log.warning("Feed '%s' failed: %s", feed["name"], exc)

    async def _process_feed(self, feed: Dict) -> None:
        url  = feed["url"]
        name = feed["name"]
        tags = feed.get("tags", [])
        ft   = feed.get("type", "text_ip")

        self.log.info("Fetching MISP feed: %s", name)

        try:
            resp = await self._get(url, timeout=45)
        except Exception as exc:
            self.log.warning("Could not fetch %s: %s", url, exc)
            return

        if ft == "text_ip":
            await self._parse_text_ips(resp.text, tags)
        elif ft == "csv_ip":
            await self._parse_csv_ips(resp.text, tags)
        elif ft == "json_list":
            await self._parse_json_list(resp.text, feed.get("ioc_type", "ip"), tags)
        elif ft == "misp":
            # MISP JSON event format — simplified parsing
            try:
                data = resp.json()
                await self._parse_misp_event(data, tags)
            except Exception:
                # Fall back to treating as text
                await self._parse_text_ips(resp.text, tags)

    async def _parse_text_ips(self, text: str, tags: List[str]) -> None:
        count = 0
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # lines can be "1.2.3.4 <count>" format (ipsum)
            ip = line.split()[0].strip()
            if self._valid_ip(ip):
                await self.upsert_ioc(
                    ioc_type="ip",
                    value=ip,
                    confidence=70,
                    threat_level="HIGH",
                    tags=tags,
                )
                count += 1
                if count >= settings.max_iocs_per_collection:
                    break

    async def _parse_csv_ips(self, text: str, tags: List[str]) -> None:
        count = 0
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # Feodo format: ip,port,first_seen,last_online,malware
            parts = line.split(",")
            ip = parts[0].strip()
            if not self._valid_ip(ip):
                continue
            malware = parts[4].strip() if len(parts) > 4 else ""
            await self.upsert_ioc(
                ioc_type="ip",
                value=ip,
                confidence=85,
                threat_level="HIGH",
                tags=tags,
                malware_family=malware,
                threat_category="c2",
            )
            count += 1
            if count >= settings.max_iocs_per_collection:
                break

    async def _parse_json_list(self, text: str, ioc_type: str, tags: List[str]) -> None:
        import json
        try:
            data = json.loads(text)
        except Exception:
            return
        items = data if isinstance(data, list) else data.get("list", [])
        for item in items[:settings.max_iocs_per_collection]:
            value = str(item).strip()
            if value:
                await self.upsert_ioc(
                    ioc_type=ioc_type,
                    value=value,
                    confidence=70,
                    threat_level="MEDIUM",
                    tags=tags,
                )

    async def _parse_misp_event(self, data: Any, tags: List[str]) -> None:
        """Minimal MISP event parser — handles both single event and manifest."""
        events = []
        if isinstance(data, dict):
            if "Event" in data:
                events = [data["Event"]]
            elif isinstance(data, list):
                events = data
        elif isinstance(data, list):
            events = data

        type_map = {
            "ip-src": "ip", "ip-dst": "ip",
            "domain": "domain", "hostname": "domain",
            "url": "url",
            "md5": "md5", "sha1": "sha1", "sha256": "sha256",
            "email-src": "email", "email-dst": "email",
        }

        for event in events[:100]:
            attrs = event.get("Attribute", [])
            for attr in attrs[:200]:
                attr_type = attr.get("type", "")
                value     = attr.get("value", "").strip()
                ioc_type  = type_map.get(attr_type)
                if not ioc_type or not value:
                    continue
                await self.upsert_ioc(
                    ioc_type=ioc_type,
                    value=value,
                    confidence=65,
                    threat_level="MEDIUM",
                    tags=tags + [attr_type],
                    description=attr.get("comment", "")[:300],
                )

    @staticmethod
    def _valid_ip(s: str) -> bool:
        try:
            ip = ipaddress.ip_address(s)
            return not ip.is_private and not ip.is_loopback
        except ValueError:
            return False
