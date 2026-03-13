"""
Collector: PhishTank
Source: https://www.phishtank.com/developer_info.php
Free JSON feed — optionally faster with an API key.
"""
from __future__ import annotations

import gzip
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from config.settings import settings
from .base import BaseCollector

PHISHTANK_URL = "http://data.phishtank.com/data/{key}/online-valid.json.gz"
ANON_URL      = "http://data.phishtank.com/data/online-valid.json.gz"


class PhishTankCollector(BaseCollector):
    SOURCE_NAME = "PHISHTANK"
    SOURCE_URL  = "https://www.phishtank.com"

    async def collect(self) -> None:
        if settings.phishtank_api_key:
            url = PHISHTANK_URL.format(key=settings.phishtank_api_key)
        else:
            url = ANON_URL

        self.log.info("Fetching PhishTank verified phish list …")
        try:
            resp = await self._get(url, timeout=120)
        except Exception as exc:
            self.log.error("PhishTank fetch failed: %s", exc)
            return

        # Decompress gzip
        try:
            raw = gzip.decompress(resp.content)
            entries = json.loads(raw)
        except Exception as exc:
            self.log.error("PhishTank decompress/parse failed: %s", exc)
            return

        self.log.info("PhishTank: %d verified phishing URLs", len(entries))

        # Upsert one threat record for this batch
        threat = await self.upsert_threat({
            "external_id":  "phishtank-verified-phish",
            "title":        "[PhishTank] Active Phishing URLs",
            "description":  "Verified phishing URLs from PhishTank community database",
            "source_url":   "https://www.phishtank.com",
            "severity":     "HIGH",
            "threat_type":  "phishing",
            "tags":         ["phishing", "phishtank"],
            "published_at": datetime.now(timezone.utc),
        })

        cap = settings.max_iocs_per_collection
        for entry in entries[:cap]:
            url_value = (entry.get("url") or "").strip()
            if not url_value:
                continue

            submitted = self._parse_date(entry.get("submission_time"))
            verified  = self._parse_date(entry.get("verification_time"))
            target    = entry.get("target", "Unknown")

            ioc = await self.upsert_ioc(
                ioc_type="url",
                value=url_value,
                confidence=95,   # PhishTank uses community verification
                threat_level="HIGH",
                threat_category="phishing",
                tags=["phishtank", "phishing", f"target:{target.lower()[:30]}"],
                description=f"Phishing URL targeting: {target}",
                raw_data={
                    "phish_id":        entry.get("phish_id"),
                    "verified":        entry.get("verified"),
                    "verification_time": entry.get("verification_time"),
                    "target":          target,
                },
            )
            await self.link_threat_ioc(threat, ioc)

            # Also add domain IOC
            try:
                host = urlparse(url_value).hostname or ""
                if host:
                    host_type = "ip" if self._is_ip(host) else "domain"
                    dom_ioc = await self.upsert_ioc(
                        ioc_type=host_type,
                        value=host,
                        confidence=85,
                        threat_level="HIGH",
                        threat_category="phishing",
                        tags=["phishtank", "phishing"],
                    )
                    await self.link_threat_ioc(threat, dom_ioc)
            except Exception:
                pass

    @staticmethod
    def _parse_date(s: Optional[str]) -> Optional[datetime]:
        if not s:
            return None
        try:
            return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S+00:00").replace(tzinfo=timezone.utc)
        except ValueError:
            return None

    @staticmethod
    def _is_ip(value: str) -> bool:
        import re
        return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", value))
