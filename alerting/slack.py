"""
CTI Agent — Slack Alerting
Sends formatted Slack messages for high-severity threats and IOC spikes.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx

from config.settings import settings

log = logging.getLogger(__name__)

SEVERITY_EMOJI = {
    "CRITICAL": "🚨",
    "HIGH":     "🔴",
    "MEDIUM":   "🟡",
    "LOW":      "🟢",
    "INFO":     "ℹ️",
}

SEVERITY_COLOR = {
    "CRITICAL": "#dc3545",
    "HIGH":     "#fd7e14",
    "MEDIUM":   "#ffc107",
    "LOW":      "#198754",
    "INFO":     "#0dcaf0",
}

# Numeric severity rank for filtering
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


class SlackAlerter:
    """
    Slack notifier for CTI Agent.
    Respects SLACK_ALERT_SEVERITY minimum level.
    """

    def __init__(self):
        self.webhook = settings.slack_webhook_url
        self.channel = settings.slack_channel
        self.min_rank = SEVERITY_RANK.get(settings.slack_alert_severity.upper(), 2)
        self.enabled  = bool(self.webhook)

        if not self.enabled:
            log.info("Slack alerting disabled (SLACK_WEBHOOK_URL not set)")

    # ── Public methods ────────────────────────────────────────

    async def alert_threat(self, threat: Any) -> None:
        """Send alert for a newly detected threat."""
        if not self._should_alert(threat.severity):
            return

        emoji = SEVERITY_EMOJI.get(threat.severity, "⚠️")
        color = SEVERITY_COLOR.get(threat.severity, "#6c757d")

        fields = [
            {"title": "Severity",  "value": threat.severity,        "short": True},
            {"title": "Source",    "value": threat.source,           "short": True},
            {"title": "CVSS",      "value": str(threat.cvss_score or "N/A"), "short": True},
            {"title": "CVE",       "value": threat.cve_id or "N/A",  "short": True},
        ]

        if threat.is_actively_exploited:
            fields.append({"title": "⚡ Status", "value": "ACTIVELY EXPLOITED", "short": True})

        if threat.mitre_techniques:
            fields.append({
                "title": "ATT&CK",
                "value": ", ".join(threat.mitre_techniques[:5]),
                "short": False,
            })

        text = (
            f"{emoji} *{threat.severity} Threat Detected*\n"
            f"{threat.title[:200]}"
        )

        await self._send({
            "text": text,
            "channel": self.channel,
            "attachments": [{
                "color":      color,
                "title":      threat.title[:300],
                "title_link": threat.source_url or "",
                "text":       (threat.description or "")[:400],
                "fields":     fields,
                "footer":     f"CTI Agent | {threat.source}",
                "footer_icon": "https://www.google.com/s2/favicons?domain=cisa.gov",
                "ts":         int(datetime.now(timezone.utc).timestamp()),
            }]
        })

    async def alert_ioc_spike(self, ioc_type: str, count: int, source: str) -> None:
        """Alert when IOC ingestion spikes unusually."""
        if count < 100:
            return
        await self._send({
            "text": (
                f"📈 *IOC Spike Detected*\n"
                f"Source `{source}` ingested *{count:,}* `{ioc_type}` IOCs in this run.\n"
                f"Review: {settings.origin_url}/dashboard/iocs"
            ),
            "channel": self.channel,
        })

    async def alert_collection_failure(self, source: str, error: str) -> None:
        """Alert on collection job failure."""
        await self._send({
            "text": (
                f"❌ *Collection Failure*\n"
                f"Source: `{source}`\n"
                f"Error: ```{error[:300]}```"
            ),
            "channel": self.channel,
        })

    async def send_daily_summary(
        self,
        total_threats: int,
        new_threats: int,
        total_iocs: int,
        new_iocs: int,
        critical_count: int,
        actively_exploited: int,
        top_sources: Dict[str, int],
    ) -> None:
        """Send a daily digest summary."""
        source_text = "\n".join(
            f"  • `{src}`: {cnt:,}" for src, cnt in sorted(top_sources.items(), key=lambda x: -x[1])[:5]
        )
        await self._send({
            "text": (
                f"📊 *CTI Agent — Daily Summary*\n"
                f"*New Threats:* {new_threats:,} | *Total:* {total_threats:,}\n"
                f"*New IOCs:* {new_iocs:,} | *Total:* {total_iocs:,}\n"
                f"*Critical Threats:* {critical_count:,}\n"
                f"*Actively Exploited:* {actively_exploited:,}\n\n"
                f"*Top Sources (new threats)*:\n{source_text}\n\n"
                f"🔗 Dashboard: {settings.origin_url}/dashboard"
            ),
            "channel": self.channel,
        })

    # ── Private ───────────────────────────────────────────────

    def _should_alert(self, severity: Optional[str]) -> bool:
        if not self.enabled:
            return False
        return SEVERITY_RANK.get((severity or "").upper(), -1) >= self.min_rank

    async def _send(self, payload: Dict[str, Any]) -> None:
        if not self.webhook:
            return
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.post(self.webhook, json=payload)
                resp.raise_for_status()
        except Exception as exc:
            log.warning("Slack alert failed: %s", exc)


# Singleton
_alerter: Optional[SlackAlerter] = None


def get_alerter() -> SlackAlerter:
    global _alerter
    if _alerter is None:
        _alerter = SlackAlerter()
    return _alerter
