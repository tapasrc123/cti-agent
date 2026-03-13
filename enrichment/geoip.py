"""
Enrichment: GeoIP + ASN Lookup
Primary  : MaxMind GeoLite2 (if license key + DB present)
Fallback : ip-api.com (free, 45 req/min, no key required)
"""
from __future__ import annotations

import asyncio
import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx
from cachetools import TTLCache

from config.settings import settings

log = logging.getLogger(__name__)

# Simple in-memory TTL cache (24h) to avoid re-querying same IPs
_cache: TTLCache = TTLCache(maxsize=10_000, ttl=86400)

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
IP_API_BATCH = "http://ip-api.com/batch"   # HTTP (ip-api.com requires HTTP for free)
IP_API_FIELDS = "status,country,countryCode,city,lat,lon,isp,org,as,asname"


class GeoIPEnricher:
    """
    Bulk-enriches IP addresses with GeoIP + ASN data.
    Uses MaxMind GeoLite2 when available, falls back to ip-api.com batch.
    """

    def __init__(self):
        self._mmdb_reader = None
        self._load_mmdb()

    def _load_mmdb(self) -> None:
        db_path = Path(settings.geoip_db_path)
        if not db_path.exists():
            log.info("GeoLite2 DB not found at %s — using ip-api.com", db_path)
            return
        try:
            import geoip2.database
            self._mmdb_reader = geoip2.database.Reader(str(db_path))
            log.info("GeoLite2 DB loaded from %s", db_path)
        except ImportError:
            log.warning("geoip2 package not installed, using ip-api.com")
        except Exception as exc:
            log.warning("Could not load GeoLite2 DB: %s", exc)

    def lookup_mmdb(self, ip: str) -> Optional[Dict[str, Any]]:
        if not self._mmdb_reader:
            return None
        try:
            record = self._mmdb_reader.city(ip)
            asn_reader_path = Path(settings.geoip_db_path).parent / "GeoLite2-ASN.mmdb"
            asn_info = {}
            if asn_reader_path.exists():
                import geoip2.database
                with geoip2.database.Reader(str(asn_reader_path)) as asn_reader:
                    asn_rec = asn_reader.asn(ip)
                    asn_info = {
                        "asn": f"AS{asn_rec.autonomous_system_number}",
                        "asn_org": asn_rec.autonomous_system_organization,
                    }
            return {
                "geo_country":      record.country.name or "",
                "geo_country_code": record.country.iso_code or "",
                "geo_city":         record.city.name or "",
                "geo_lat":          float(record.location.latitude or 0),
                "geo_lon":          float(record.location.longitude or 0),
                **asn_info,
            }
        except Exception:
            return None

    async def enrich_ips(self, ips: List[str]) -> Dict[str, Dict[str, Any]]:
        """Return {ip: geo_data} mapping for a list of IPs."""
        results: Dict[str, Dict[str, Any]] = {}
        to_query: List[str] = []

        for ip in ips:
            if not IP_RE.match(ip):
                continue
            if ip in _cache:
                results[ip] = _cache[ip]
                continue
            # Try MaxMind first
            mmdb_result = self.lookup_mmdb(ip)
            if mmdb_result:
                _cache[ip] = mmdb_result
                results[ip] = mmdb_result
            else:
                to_query.append(ip)

        if to_query:
            api_results = await self._query_ipapi_batch(to_query)
            results.update(api_results)

        return results

    async def _query_ipapi_batch(self, ips: List[str]) -> Dict[str, Dict[str, Any]]:
        """ip-api.com batch endpoint: max 100 IPs per request, 15 req/min."""
        results: Dict[str, Dict[str, Any]] = {}
        BATCH = 100

        for i in range(0, len(ips), BATCH):
            batch = ips[i: i + BATCH]
            try:
                async with httpx.AsyncClient(timeout=15) as client:
                    resp = await client.post(
                        IP_API_BATCH,
                        json=[{"query": ip, "fields": IP_API_FIELDS} for ip in batch],
                    )
                    items = resp.json()
            except Exception as exc:
                log.warning("ip-api.com batch failed: %s", exc)
                continue

            for ip, item in zip(batch, items):
                if item.get("status") != "success":
                    continue
                # Parse AS string "AS1234 Some Org"
                asn_raw = item.get("as", "")
                asn_parts = asn_raw.split(" ", 1)
                asn     = asn_parts[0] if asn_parts else ""
                asn_org = asn_parts[1] if len(asn_parts) > 1 else item.get("asname", "")

                geo = {
                    "geo_country":      item.get("country", ""),
                    "geo_country_code": item.get("countryCode", ""),
                    "geo_city":         item.get("city", ""),
                    "geo_lat":          item.get("lat"),
                    "geo_lon":          item.get("lon"),
                    "asn":              asn,
                    "asn_org":          asn_org or item.get("isp", ""),
                }
                results[ip] = geo
                _cache[ip] = geo

            if i + BATCH < len(ips):
                await asyncio.sleep(4)  # 15 req/min ≈ 4s between batches

        return results


# Singleton
_enricher: Optional[GeoIPEnricher] = None


def get_enricher() -> GeoIPEnricher:
    global _enricher
    if _enricher is None:
        _enricher = GeoIPEnricher()
    return _enricher
