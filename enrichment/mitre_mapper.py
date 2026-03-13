"""
Enrichment: MITRE ATT&CK Technique Mapper
Maps malware families, threat categories, and tags → ATT&CK technique IDs.
Uses a keyword-based heuristic map plus the live ATT&CK cache from the collector.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Set

# ─────────────────────────────────────────────────────────────
#  Keyword → Technique mapping (curated heuristic)
# ─────────────────────────────────────────────────────────────
KEYWORD_TECH_MAP: Dict[str, List[str]] = {
    # Execution
    "powershell":       ["T1059.001"],
    "cmd":              ["T1059.003"],
    "wscript":          ["T1059.005"],
    "mshta":            ["T1059.005"],
    "script":           ["T1059"],
    "macro":            ["T1059.005"],
    "vba":              ["T1059.005"],
    # Persistence
    "registry":         ["T1547.001"],
    "autorun":          ["T1547.001"],
    "scheduled task":   ["T1053.005"],
    "cron":             ["T1053.003"],
    "startup":          ["T1547.001"],
    "service":          ["T1543.003"],
    # Credential Access
    "mimikatz":         ["T1003.001"],
    "credential dump":  ["T1003"],
    "lsass":            ["T1003.001"],
    "hashdump":         ["T1003"],
    "kerberoast":       ["T1558.003"],
    "pass the hash":    ["T1550.002"],
    # Network
    "c2":               ["T1071", "T1095"],
    "command and control": ["T1071"],
    "beacon":           ["T1071.001"],
    "cobalt strike":    ["T1071.001", "T1059.003"],
    "dns":              ["T1071.004"],
    "http":             ["T1071.001"],
    "https":            ["T1071.001"],
    "tcp":              ["T1095"],
    # Lateral Movement
    "lateral movement": ["T1021"],
    "rdp":              ["T1021.001"],
    "smb":              ["T1021.002"],
    "winrm":            ["T1021.006"],
    "psexec":           ["T1021.002"],
    # Exfiltration
    "exfil":            ["T1041"],
    "data theft":       ["T1041", "T1567"],
    "ftp":              ["T1048.003"],
    # Impact
    "ransomware":       ["T1486", "T1490"],
    "encrypt":          ["T1486"],
    "wipe":             ["T1561"],
    "ddos":             ["T1498"],
    # Phishing
    "phishing":         ["T1566.001", "T1566.002"],
    "spearphish":       ["T1566.001"],
    "attachment":       ["T1566.001"],
    "link":             ["T1566.002"],
    # Discovery
    "scan":             ["T1046"],
    "nmap":             ["T1046"],
    "port scan":        ["T1046"],
    "enumeration":      ["T1082"],
    # Defence Evasion
    "obfuscation":      ["T1027"],
    "packer":           ["T1027.002"],
    "injection":        ["T1055"],
    "process injection":["T1055"],
    "dll hijack":       ["T1574.001"],
    "rootkit":          ["T1014"],
    "living off land":  ["T1218"],
    # Initial Access
    "exploit":          ["T1190"],
    "zero-day":         ["T1190"],
    "sql injection":    ["T1190"],
    "rce":              ["T1190"],
    "brute force":      ["T1110"],
    "password spray":   ["T1110.003"],
    # Malware families
    "emotet":           ["T1078", "T1566.001", "T1059.001"],
    "trickbot":         ["T1078", "T1003.001", "T1021.002"],
    "ryuk":             ["T1486", "T1490", "T1021.002"],
    "revil":            ["T1486", "T1486"],
    "lockbit":          ["T1486", "T1490"],
    "conti":            ["T1486", "T1490"],
    "wannacry":         ["T1486", "T1210"],
    "qakbot":           ["T1566.001", "T1059.001", "T1021.002"],
    "icedid":           ["T1566.001", "T1055"],
    "dridex":           ["T1566.001", "T1055", "T1003.001"],
    "formbook":         ["T1056.001", "T1082"],
    "redline":          ["T1555", "T1082"],
    "agentTesla":       ["T1056.001", "T1041"],
    "remcos":           ["T1059.003", "T1071.001"],
    "njrat":            ["T1059.003", "T1071.001"],
    "asyncrat":         ["T1059.001", "T1071.001"],
    "apt":              ["T1566.001", "T1078"],
    "botnet":           ["T1583.001", "T1595"],
}

# Tactic display names
TACTIC_NAMES: Dict[str, str] = {
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0010": "Exfiltration",
    "TA0011": "Command and Control",
    "TA0040": "Impact",
    "TA0042": "Resource Development",
    "TA0043": "Reconnaissance",
}


class MitreMapper:
    """Maps free-text context fields to ATT&CK technique IDs."""

    @staticmethod
    def map_techniques(
        *,
        malware_family: Optional[str] = None,
        tags: Optional[List[str]] = None,
        description: Optional[str] = None,
        threat_category: Optional[str] = None,
    ) -> List[str]:
        """Return sorted, deduplicated list of ATT&CK technique IDs."""
        technique_set: Set[str] = set()
        inputs = []

        if malware_family:
            inputs.append(malware_family.lower())
        if threat_category:
            inputs.append(threat_category.lower())
        if description:
            inputs.append(description.lower())
        if tags:
            inputs.extend(t.lower() for t in tags)

        combined = " ".join(inputs)

        for keyword, techs in KEYWORD_TECH_MAP.items():
            if keyword in combined:
                technique_set.update(techs)

        return sorted(technique_set)

    @staticmethod
    def get_tactic_for_technique(technique_id: str) -> Optional[str]:
        """Basic tactic inference from technique prefix."""
        # Full lookup would require the ATT&CK bundle cache
        from collectors.mitre_attack import MitreAttackCollector
        tech = MitreAttackCollector.get_technique(technique_id)
        if tech and tech.get("tactics"):
            return tech["tactics"][0]
        return None

    @staticmethod
    def technique_url(technique_id: str) -> str:
        clean = technique_id.replace(".", "/")
        return f"https://attack.mitre.org/techniques/{clean}"

    @staticmethod
    def tactic_name(tactic_id: str) -> str:
        return TACTIC_NAMES.get(tactic_id, tactic_id)
