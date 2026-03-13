"""
Collector: MITRE ATT&CK Enterprise Framework
Source: https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
Populates technique/tactic metadata used for IOC enrichment mapping.
No API key required.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .base import BaseCollector

ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)


class MitreAttackCollector(BaseCollector):
    SOURCE_NAME = "MITRE_ATTACK"
    SOURCE_URL  = "https://attack.mitre.org"

    # In-memory cache of techniques (populated once, used by enrichment)
    _technique_cache: Dict[str, Dict] = {}

    async def collect(self) -> None:
        self.log.info("Fetching MITRE ATT&CK Enterprise bundle …")
        resp = await self._get(ATTACK_URL, timeout=120)
        bundle = resp.json()

        objects = bundle.get("objects", [])
        techniques     = []
        attack_patterns = []
        campaigns      = []
        groups         = []
        software       = []

        for obj in objects:
            obj_type = obj.get("type", "")
            if obj_type == "attack-pattern":
                attack_patterns.append(obj)
            elif obj_type == "intrusion-set":
                groups.append(obj)
            elif obj_type == "campaign":
                campaigns.append(obj)
            elif obj_type in ("tool", "malware"):
                software.append(obj)

        self.log.info(
            "MITRE ATT&CK: %d techniques, %d groups, %d software",
            len(attack_patterns), len(groups), len(software),
        )

        # Store techniques as threats for reference / dashboard display
        for ap in attack_patterns:
            external_refs = ap.get("external_references", [])
            tech_id = next(
                (r["external_id"] for r in external_refs
                 if r.get("source_name") == "mitre-attack"),
                None
            )
            if not tech_id:
                continue

            name        = ap.get("name", "")
            description = ap.get("description", "")[:2000]
            phases      = ap.get("kill_chain_phases", [])
            tactics     = [p["phase_name"] for p in phases]
            is_subtechnique = "." in tech_id

            # Cache for use by enrichment
            MitreAttackCollector._technique_cache[tech_id] = {
                "id": tech_id,
                "name": name,
                "tactics": tactics,
                "url": next(
                    (r.get("url", "") for r in external_refs if r.get("source_name") == "mitre-attack"),
                    ""
                ),
            }

            threat_data = {
                "external_id":    tech_id,
                "title":          f"[ATT&CK] {tech_id}: {name}",
                "description":    description,
                "source_url":     next(
                    (r.get("url", "") for r in external_refs if r.get("source_name") == "mitre-attack"),
                    f"https://attack.mitre.org/techniques/{tech_id.replace('.','/')}",
                ),
                "severity":       "INFO",
                "threat_type":    "technique",
                "tags":           ["mitre-attack"] + tactics + (["subtechnique"] if is_subtechnique else []),
                "mitre_tactics":  tactics,
                "mitre_techniques": [tech_id],
                "published_at":   self._parse_date(ap.get("created")),
                "raw_data": {
                    "stix_id": ap.get("id"),
                    "platforms": ap.get("x_mitre_platforms", []),
                    "data_sources": ap.get("x_mitre_data_sources", []),
                    "detection": ap.get("x_mitre_detection", "")[:500],
                },
            }
            await self.upsert_threat(threat_data)

        # Process threat actor groups
        for group in groups:
            external_refs = group.get("external_references", [])
            group_id = next(
                (r["external_id"] for r in external_refs if r.get("source_name") == "mitre-attack"),
                None
            )
            if not group_id:
                continue

            aliases = group.get("aliases", [])
            await self.upsert_threat({
                "external_id":  group_id,
                "title":        f"[ATT&CK Group] {group.get('name', '')}",
                "description":  group.get("description", "")[:2000],
                "source_url":   next(
                    (r.get("url", "") for r in external_refs if "mitre" in r.get("source_name", "")),
                    ""
                ),
                "severity":     "HIGH",
                "threat_type":  "threat-actor",
                "tags":         ["mitre-attack", "threat-group"] + aliases[:5],
                "published_at": self._parse_date(group.get("created")),
                "raw_data":     {"aliases": aliases, "stix_id": group.get("id")},
            })

    @staticmethod
    def _parse_date(s: Optional[str]) -> Optional[datetime]:
        if not s:
            return None
        for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
            try:
                return datetime.strptime(s[:27], fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        return None

    @classmethod
    def get_technique(cls, technique_id: str) -> Optional[Dict]:
        return cls._technique_cache.get(technique_id)
