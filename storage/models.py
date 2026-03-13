"""
CTI Agent - SQLAlchemy ORM Models
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    Boolean, Column, DateTime, Float, ForeignKey,
    Integer, JSON, String, Text, UniqueConstraint,
    Index, func,
)
from sqlalchemy.dialects.postgresql import ARRAY, UUID
from sqlalchemy.orm import DeclarativeBase, relationship


class Base(DeclarativeBase):
    pass


# ─────────────────────────────────────────────────────────────
#  Threat  (vulnerability / campaign / advisory)
# ─────────────────────────────────────────────────────────────
class Threat(Base):
    __tablename__ = "threats"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # Identity
    title           = Column(String(1000), nullable=False)
    description     = Column(Text)
    source          = Column(String(100), nullable=False)   # CISA_KEV, NVD, OTX …
    source_url      = Column(String(2000))
    external_id     = Column(String(200))                   # CVE-ID / pulse-id / etc.

    # Severity
    severity        = Column(String(20), default="UNKNOWN")  # CRITICAL/HIGH/MEDIUM/LOW/INFO
    cvss_score      = Column(Float)
    cvss_vector     = Column(String(200))
    epss_score      = Column(Float)                          # Exploit Prediction Scoring
    is_actively_exploited = Column(Boolean, default=False)

    # Classification
    threat_type     = Column(String(100))   # malware, ransomware, phishing, vuln, apt …
    cve_id          = Column(String(50))
    cwe_id          = Column(String(50))
    affected_products = Column(ARRAY(String))
    affected_vendors  = Column(ARRAY(String))
    tags            = Column(ARRAY(String), default=[])
    mitre_tactics   = Column(ARRAY(String), default=[])     # TA0001 …
    mitre_techniques = Column(ARRAY(String), default=[])    # T1059 …

    # STIX
    stix_id         = Column(String(200))   # vulnerability--<uuid>

    # Dates
    published_at    = Column(DateTime(timezone=True))
    collected_at    = Column(DateTime(timezone=True), default=func.now())
    updated_at      = Column(DateTime(timezone=True), onupdate=func.now())

    # Raw payload
    raw_data        = Column(JSON)

    # Relationships
    iocs = relationship("IOC", secondary="threat_iocs", back_populates="threats",
                        lazy="selectin")

    __table_args__ = (
        UniqueConstraint("source", "external_id", name="uq_threat_source_extid"),
        Index("ix_threat_cve", "cve_id"),
        Index("ix_threat_severity", "severity"),
        Index("ix_threat_source", "source"),
        Index("ix_threat_collected_at", "collected_at"),
        Index("ix_threat_actively_exploited", "is_actively_exploited"),
    )

    def __repr__(self) -> str:
        return f"<Threat {self.external_id or self.id} [{self.severity}]>"


# ─────────────────────────────────────────────────────────────
#  IOC  (Indicator of Compromise)
# ─────────────────────────────────────────────────────────────
class IOC(Base):
    __tablename__ = "iocs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    # Core
    ioc_type    = Column(String(50), nullable=False)  # ip|domain|url|sha256|md5|sha1|email|cve|yara
    value       = Column(String(4000), nullable=False)
    source      = Column(String(100), nullable=False)

    # Scoring
    confidence  = Column(Integer, default=50)       # 0–100
    threat_level = Column(String(20), default="MEDIUM")  # CRITICAL/HIGH/MEDIUM/LOW

    # Context
    malware_family  = Column(String(500))
    threat_category = Column(String(200))           # botnet, c2, ransomware …
    tags            = Column(ARRAY(String), default=[])
    mitre_techniques = Column(ARRAY(String), default=[])
    description     = Column(Text)

    # Lifecycle
    first_seen  = Column(DateTime(timezone=True), default=func.now())
    last_seen   = Column(DateTime(timezone=True), default=func.now())
    is_active   = Column(Boolean, default=True)

    # GeoIP / ASN enrichment (for IP/domain IOCs)
    geo_country     = Column(String(100))
    geo_country_code = Column(String(10))
    geo_city        = Column(String(200))
    geo_lat         = Column(Float)
    geo_lon         = Column(Float)
    asn             = Column(String(20))
    asn_org         = Column(String(500))

    # VirusTotal enrichment
    vt_positives    = Column(Integer)
    vt_total        = Column(Integer)
    vt_score        = Column(String(20))    # "45/72"
    vt_permalink    = Column(String(500))

    # Shodan enrichment (for IPs)
    shodan_ports    = Column(ARRAY(Integer))
    shodan_vulns    = Column(ARRAY(String))
    shodan_hostnames = Column(ARRAY(String))
    shodan_data     = Column(JSON)

    # STIX 2.1
    stix_id         = Column(String(200))   # indicator--<uuid>

    # Raw
    raw_data        = Column(JSON)

    # Relationships
    threats = relationship("Threat", secondary="threat_iocs", back_populates="iocs",
                           lazy="selectin")

    __table_args__ = (
        UniqueConstraint("ioc_type", "value", "source", name="uq_ioc_type_value_source"),
        Index("ix_ioc_type", "ioc_type"),
        Index("ix_ioc_value", "value"),
        Index("ix_ioc_source", "source"),
        Index("ix_ioc_threat_level", "threat_level"),
        Index("ix_ioc_is_active", "is_active"),
        Index("ix_ioc_first_seen", "first_seen"),
        Index("ix_ioc_last_seen", "last_seen"),
    )

    def __repr__(self) -> str:
        return f"<IOC [{self.ioc_type}] {self.value[:60]}>"


# ─────────────────────────────────────────────────────────────
#  ThreatIOC  (many-to-many junction)
# ─────────────────────────────────────────────────────────────
class ThreatIOC(Base):
    __tablename__ = "threat_iocs"

    threat_id = Column(UUID(as_uuid=True), ForeignKey("threats.id", ondelete="CASCADE"),
                       primary_key=True)
    ioc_id    = Column(UUID(as_uuid=True), ForeignKey("iocs.id", ondelete="CASCADE"),
                       primary_key=True)
    linked_at = Column(DateTime(timezone=True), default=func.now())


# ─────────────────────────────────────────────────────────────
#  CollectionRun  (audit log for each scheduled run)
# ─────────────────────────────────────────────────────────────
class CollectionRun(Base):
    __tablename__ = "collection_runs"

    id          = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    source      = Column(String(100), nullable=False)
    status      = Column(String(20), default="RUNNING")   # RUNNING/SUCCESS/FAILED
    threats_new = Column(Integer, default=0)
    threats_updated = Column(Integer, default=0)
    iocs_new    = Column(Integer, default=0)
    iocs_updated = Column(Integer, default=0)
    error_msg   = Column(Text)
    started_at  = Column(DateTime(timezone=True), default=func.now())
    finished_at = Column(DateTime(timezone=True))
    duration_s  = Column(Float)

    __table_args__ = (
        Index("ix_run_source", "source"),
        Index("ix_run_started_at", "started_at"),
        Index("ix_run_status", "status"),
    )

    def __repr__(self) -> str:
        return f"<CollectionRun {self.source} {self.status}>"
