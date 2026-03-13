"""
Collector: NIST National Vulnerability Database (NVD) CVE Feed
Source  : https://nvd.nist.gov/developers/vulnerabilities
API URL : https://services.nvd.nist.gov/rest/json/cves/2.0
Optional API key for higher rate limits.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from config.settings import settings
from .base import BaseCollector, cvss_to_severity


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000


class NvdCveCollector(BaseCollector):
    SOURCE_NAME = "NVD"
    SOURCE_URL  = "https://nvd.nist.gov/"

    async def collect(self) -> None:
        # Collect last 48 h of CVEs to catch any backfilled entries
        end   = datetime.now(timezone.utc)
        start = end - timedelta(hours=48)

        params: Dict[str, Any] = {
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "pubEndDate":   end.strftime("%Y-%m-%dT%H:%M:%S.999"),
            "resultsPerPage": PAGE_SIZE,
            "startIndex": 0,
        }
        headers: Dict[str, str] = {}
        if settings.nvd_api_key:
            headers["apiKey"] = settings.nvd_api_key

        self.log.info("Fetching NVD CVEs from %s to %s …", start.date(), end.date())

        total_collected = 0
        start_index = 0

        while True:
            params["startIndex"] = start_index
            resp = await self._get(NVD_API, headers=headers, params=params, timeout=60)
            body = resp.json()

            total_results = body.get("totalResults", 0)
            items = body.get("vulnerabilities", [])
            if not items:
                break

            self.log.info(
                "Processing NVD page startIndex=%d (%d/%d total)",
                start_index, start_index + len(items), total_results,
            )

            for item in items:
                await self._process_cve(item.get("cve", {}))
                total_collected += 1
                if total_collected >= settings.max_iocs_per_collection:
                    self.log.warning("Reached MAX_IOCS_PER_COLLECTION cap, stopping.")
                    return

            start_index += PAGE_SIZE
            if start_index >= total_results:
                break

            # Respect NVD rate limits: 5 req/30s without key, 50 req/30s with key
            delay = 0.6 if settings.nvd_api_key else 6.0
            await asyncio.sleep(delay)

    async def _process_cve(self, cve: Dict[str, Any]) -> None:
        cve_id = cve.get("id", "")
        if not cve_id:
            return

        descriptions = cve.get("descriptions", [])
        description  = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"), ""
        )

        # CVSS scoring (try v3.1, v3.0, v2)
        cvss_score  = None
        cvss_vector = None
        metrics = cve.get("metrics", {})
        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(metric_key, [])
            if entries:
                cvss_data  = entries[0].get("cvssData", {})
                cvss_score = cvss_data.get("baseScore")
                cvss_vector = cvss_data.get("vectorString")
                break

        severity = cvss_to_severity(cvss_score)

        # CWE
        weaknesses = cve.get("weaknesses", [])
        cwe_id = None
        for w in weaknesses:
            for wd in w.get("description", []):
                if wd.get("lang") == "en" and wd.get("value", "").startswith("CWE-"):
                    cwe_id = wd["value"]
                    break

        # Affected products
        configs = cve.get("configurations", [])
        products = []
        vendors  = []
        for cfg in configs:
            for node in cfg.get("nodes", []):
                for cpe_match in node.get("cpeMatch", []):
                    cpe = cpe_match.get("criteria", "")
                    parts = cpe.split(":")
                    if len(parts) >= 5:
                        vendors.append(parts[3])
                        products.append(parts[4])

        # References
        refs = [r.get("url", "") for r in cve.get("references", [])][:10]

        published  = self._parse_date(cve.get("published"))
        tags = ["nvd"]
        if severity in ("CRITICAL", "HIGH"):
            tags.append("high-severity")

        threat_data = {
            "external_id":       cve_id,
            "title":             f"[NVD] {cve_id}",
            "description":       description,
            "source_url":        f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "severity":          severity,
            "cvss_score":        cvss_score,
            "cvss_vector":       cvss_vector,
            "cve_id":            cve_id,
            "cwe_id":            cwe_id,
            "threat_type":       "vulnerability",
            "affected_vendors":  list(set(vendors))[:20],
            "affected_products": list(set(products))[:20],
            "tags":              tags,
            "published_at":      published,
            "raw_data":          {"refs": refs, "cwe": cwe_id},
        }
        threat = await self.upsert_threat(threat_data)

        # IOC: CVE
        ioc = await self.upsert_ioc(
            ioc_type="cve",
            value=cve_id,
            confidence=80,
            threat_level=severity,
            tags=tags,
            description=description[:500] if description else "",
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
