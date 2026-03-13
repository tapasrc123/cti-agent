"""
Collector: Abuse.ch (URLhaus + MalwareBazaar + ThreatFox)
All free, no API key required for URLhaus and MalwareBazaar.
ThreatFox now requires an API key:
  https://threatfox.abuse.ch/api/  →  set ABUSE_CH_API_KEY in .env

  - URLhaus    : https://urlhaus-api.abuse.ch/
  - MalwareBazaar: https://bazaar.abuse.ch/
  - ThreatFox  : https://threatfox-api.abuse.ch/api/v1/ (Auth-Key required)
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from config.settings import settings
from .base import BaseCollector

URLHAUS_API     = "https://urlhaus-api.abuse.ch/v1"
BAZAAR_API      = "https://mb-api.abuse.ch/api/v1"
THREATFOX_API   = "https://threatfox-api.abuse.ch/api/v1"

CONFIDENCE_MAP = {"high": 90, "medium": 65, "low": 40}


class AbusechCollector(BaseCollector):
    SOURCE_NAME = "ABUSE_CH"
    SOURCE_URL  = "https://abuse.ch"

    async def collect(self) -> None:
        """Run all three sub-collectors sequentially so a single failure
        does NOT abort the others.

        All abuse.ch APIs now require an Auth-Key header.
        Set ABUSE_CH_API_KEY in .env (free, register at https://abuse.ch/).
        """
        api_key = settings.abuse_ch_api_key
        if not api_key:
            self.log.warning(
                "ABUSE_CH_API_KEY not set — skipping all Abuse.ch collectors "
                "(URLhaus, MalwareBazaar, ThreatFox). "
                "Get a free key at https://abuse.ch/"
            )
            return

        self._auth_headers = {"Auth-Key": api_key}

        for coro_fn, name in [
            (self._collect_urlhaus,  "URLhaus"),
            (self._collect_bazaar,   "MalwareBazaar"),
            (self._collect_threatfox,"ThreatFox"),
        ]:
            try:
                await coro_fn()
            except Exception as exc:
                self.log.warning(
                    "Abuse.ch sub-collector '%s' failed: %s", name, exc
                )

    # ── URLhaus ───────────────────────────────────────────────
    async def _collect_urlhaus(self) -> None:
        self.log.info("Fetching URLhaus recent URLs …")
        resp = await self._post(
            f"{URLHAUS_API}/urls/recent/",
            json={"limit": "1000"},
            headers=self._auth_headers,
            timeout=60,
        )
        data = resp.json()
        urls = data.get("urls", [])
        self.log.info("URLhaus: %d URLs", len(urls))

        for entry in urls:
            url_value = entry.get("url", "").strip()
            if not url_value:
                continue
            host  = entry.get("host", "")
            tags  = entry.get("tags") or []
            threat = entry.get("threat", "malware_download")

            # Upsert URL IOC
            ioc = await self.upsert_ioc(
                ioc_type="url",
                value=url_value,
                confidence=80,
                threat_level="HIGH" if entry.get("url_status") == "online" else "MEDIUM",
                threat_category=threat,
                malware_family=", ".join(tags[:5]),
                tags=["urlhaus"] + tags[:10],
                description=f"URLhaus: {threat} (status: {entry.get('url_status', 'unknown')})",
                raw_data=entry,
            )

            # Also add domain/IP IOC
            if host:
                host_type = "ip" if self._is_ip(host) else "domain"
                await self.upsert_ioc(
                    ioc_type=host_type,
                    value=host,
                    confidence=75,
                    threat_level="HIGH",
                    tags=["urlhaus"] + tags[:5],
                )

    # ── MalwareBazaar ─────────────────────────────────────────
    async def _collect_bazaar(self) -> None:
        self.log.info("Fetching MalwareBazaar recent samples …")
        resp = await self._post(
            BAZAAR_API,
            json={"query": "get_recent", "selector": "100"},
            headers=self._auth_headers,
            timeout=60,
        )
        data = resp.json()
        if data.get("query_status") != "ok":
            self.log.warning("MalwareBazaar returned: %s", data.get("query_status"))
            return

        samples = data.get("data", [])
        self.log.info("MalwareBazaar: %d samples", len(samples))

        for sample in samples:
            sha256     = sample.get("sha256_hash", "")
            sha1       = sample.get("sha1_hash", "")
            md5        = sample.get("md5_hash", "")
            tags       = sample.get("tags") or []
            sig        = sample.get("signature", "")
            file_type  = sample.get("file_type", "")
            file_name  = sample.get("file_name", "")
            reporter   = sample.get("reporter", "")

            description = (
                f"Malware sample: {sig or 'unknown'} | "
                f"File: {file_name} ({file_type}) | "
                f"Reported by: {reporter}"
            )

            if sha256:
                await self.upsert_ioc(
                    ioc_type="sha256",
                    value=sha256,
                    confidence=90,
                    threat_level="HIGH",
                    malware_family=sig,
                    tags=["malwarebazaar"] + tags[:10],
                    description=description,
                    raw_data=sample,
                )
            if sha1:
                await self.upsert_ioc(
                    ioc_type="sha1",
                    value=sha1,
                    confidence=85,
                    threat_level="HIGH",
                    malware_family=sig,
                    tags=["malwarebazaar"],
                )
            if md5:
                await self.upsert_ioc(
                    ioc_type="md5",
                    value=md5,
                    confidence=80,
                    threat_level="HIGH",
                    malware_family=sig,
                    tags=["malwarebazaar"],
                )

    # ── ThreatFox ─────────────────────────────────────────────
    async def _collect_threatfox(self) -> None:
        self.log.info("Fetching ThreatFox recent IOCs …")
        resp = await self._post(
            THREATFOX_API,
            json={"query": "get_iocs", "days": 1},
            headers=self._auth_headers,
            timeout=60,
        )
        data = resp.json()
        if data.get("query_status") != "ok":
            self.log.warning("ThreatFox returned: %s", data.get("query_status"))
            return

        iocs_raw = data.get("data", [])
        self.log.info("ThreatFox: %d IOCs", len(iocs_raw))

        for entry in iocs_raw:
            ioc_value        = entry.get("ioc", "").strip()
            ioc_type_raw     = entry.get("ioc_type", "")
            malware          = entry.get("malware", "")
            tags             = entry.get("tags") or []
            threat_type      = entry.get("threat_type", "")
            confidence_level = entry.get("confidence_level", 50)
            comment          = entry.get("comment", "")

            # Normalise IOC type
            ioc_type = self._map_tf_type(ioc_type_raw, ioc_value)
            if not ioc_type or not ioc_value:
                continue

            # Strip port from ip:port values
            if ioc_type == "ip" and ":" in ioc_value:
                ioc_value = ioc_value.split(":")[0]

            # Map numeric confidence to severity string
            if confidence_level >= 80:
                threat_level = "HIGH"
            elif confidence_level >= 50:
                threat_level = "MEDIUM"
            else:
                threat_level = "LOW"

            await self.upsert_ioc(
                ioc_type=ioc_type,
                value=ioc_value,
                confidence=confidence_level,
                threat_level=threat_level,
                malware_family=malware,
                threat_category=threat_type,
                tags=["threatfox"] + tags[:10],
                description=comment[:500] if comment else f"ThreatFox: {malware} — {threat_type}",
                raw_data=entry,
            )

    # ── helpers ──────────────────────────────────────────────
    @staticmethod
    def _is_ip(value: str) -> bool:
        import re
        return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", value))

    @staticmethod
    def _map_tf_type(raw: str, value: str) -> Optional[str]:
        mapping = {
            "ip:port":    "ip",
            "domain":     "domain",
            "url":        "url",
            "md5_hash":   "md5",
            "sha256_hash":"sha256",
        }
        return mapping.get(raw.lower(), None)
