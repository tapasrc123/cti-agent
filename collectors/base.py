"""
CTI Agent - Base Collector Class
All collectors inherit from BaseCollector
"""
from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type

from config.settings import settings
from storage.models import CollectionRun, IOC, Threat, ThreatIOC

log = logging.getLogger(__name__)

# ── Severity helpers ──────────────────────────────────────────
def cvss_to_severity(score: Optional[float]) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "INFO"


# ── HTTP Client ───────────────────────────────────────────────
HTTP_HEADERS = {
    "User-Agent": f"CTI-Agent/{settings.app_version} (github.com/YOUR_ORG/cti-agent)",
    "Accept": "application/json",
}

def make_http_client(timeout: int = 30) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        headers=HTTP_HEADERS,
        timeout=timeout,
        follow_redirects=True,
        verify=True,
    )


# ── Base Collector ────────────────────────────────────────────
class BaseCollector(ABC):
    """Abstract base class for all CTI data collectors."""

    SOURCE_NAME: str = "UNKNOWN"
    SOURCE_URL: str = ""
    REQUIRES_API_KEY: bool = False

    def __init__(self, db: AsyncSession):
        self.db = db
        self.log = logging.getLogger(f"collector.{self.SOURCE_NAME.lower()}")
        self._run: Optional[CollectionRun] = None
        self._new_threats = 0
        self._upd_threats = 0
        self._new_iocs = 0
        self._upd_iocs = 0

    # ── Public entry point ──────────────────────────────────────
    async def run(self) -> CollectionRun:
        """Execute collection, persist results, return run audit record."""
        self._run = CollectionRun(source=self.SOURCE_NAME, status="RUNNING")
        self.db.add(self._run)
        await self.db.flush()

        t0 = time.monotonic()
        try:
            await self.collect()
            self._run.status = "SUCCESS"
        except Exception as exc:
            self._run.status = "FAILED"
            self._run.error_msg = str(exc)[:2000]
            self.log.error("Collection failed: %s", exc, exc_info=True)
        finally:
            self._run.finished_at = datetime.now(timezone.utc)
            self._run.duration_s = round(time.monotonic() - t0, 2)
            self._run.threats_new = self._new_threats
            self._run.threats_updated = self._upd_threats
            self._run.iocs_new = self._new_iocs
            self._run.iocs_updated = self._upd_iocs
            await self.db.commit()

        self.log.info(
            "Run finished [%s] +%d threats, +%d IOCs in %.1fs",
            self._run.status, self._new_threats, self._new_iocs, self._run.duration_s,
        )
        return self._run

    # ── Abstract method ──────────────────────────────────────────
    @abstractmethod
    async def collect(self) -> None:
        """Subclasses implement their collection logic here."""

    # ── Helper: upsert Threat ────────────────────────────────────
    async def upsert_threat(self, data: Dict[str, Any]) -> Threat:
        external_id = data.get("external_id")
        stmt = select(Threat).where(
            Threat.source == self.SOURCE_NAME,
            Threat.external_id == external_id,
        )
        result = await self.db.execute(stmt)
        threat = result.scalar_one_or_none()

        if threat:
            for k, v in data.items():
                if v is not None:
                    setattr(threat, k, v)
            self._upd_threats += 1
        else:
            threat = Threat(
                source=self.SOURCE_NAME,
                stix_id=f"vulnerability--{uuid4()}",
                **{k: v for k, v in data.items() if hasattr(Threat, k)},
            )
            self.db.add(threat)
            self._new_threats += 1

        await self.db.flush()
        return threat

    # ── Helper: upsert IOC ───────────────────────────────────────
    async def upsert_ioc(self, ioc_type: str, value: str, **kwargs) -> IOC:
        value = value.strip()
        if not value or len(value) > 4000:
            raise ValueError(f"Invalid IOC value (len={len(value)})")

        stmt = select(IOC).where(
            IOC.ioc_type == ioc_type,
            IOC.value == value,
            IOC.source == self.SOURCE_NAME,
        )
        result = await self.db.execute(stmt)
        ioc = result.scalar_one_or_none()

        if ioc:
            ioc.last_seen = datetime.now(timezone.utc)
            for k, v in kwargs.items():
                if v is not None and hasattr(ioc, k):
                    setattr(ioc, k, v)
            self._upd_iocs += 1
        else:
            ioc = IOC(
                ioc_type=ioc_type,
                value=value,
                source=self.SOURCE_NAME,
                stix_id=f"indicator--{uuid4()}",
                **{k: v for k, v in kwargs.items() if hasattr(IOC, k)},
            )
            self.db.add(ioc)
            self._new_iocs += 1

        await self.db.flush()
        return ioc

    # ── Helper: link Threat ↔ IOC ────────────────────────────────
    async def link_threat_ioc(self, threat: Threat, ioc: IOC) -> None:
        stmt = select(ThreatIOC).where(
            ThreatIOC.threat_id == threat.id,
            ThreatIOC.ioc_id == ioc.id,
        )
        result = await self.db.execute(stmt)
        if result.scalar_one_or_none() is None:
            self.db.add(ThreatIOC(threat_id=threat.id, ioc_id=ioc.id))
            await self.db.flush()

    # ── Helper: HTTP GET with retry ──────────────────────────────
    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=30),
        retry=retry_if_exception_type((httpx.TransportError, httpx.TimeoutException)),
    )
    async def _get(self, url: str, headers: Optional[Dict] = None,
                   params: Optional[Dict] = None, timeout: int = 30) -> httpx.Response:
        async with make_http_client(timeout) as client:
            resp = await client.get(url, headers=headers, params=params)
            resp.raise_for_status()
            return resp

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=30),
        retry=retry_if_exception_type((httpx.TransportError, httpx.TimeoutException)),
    )
    async def _post(self, url: str, json: Optional[Dict] = None,
                    headers: Optional[Dict] = None, timeout: int = 30) -> httpx.Response:
        async with make_http_client(timeout) as client:
            resp = await client.post(url, json=json, headers=headers)
            resp.raise_for_status()
            return resp
