"""
CTI Agent — APScheduler Job Scheduler
Runs all collectors on a configurable interval (default 1h).
Includes GeoIP enrichment pass after each collection cycle.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import List, Optional

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger
from apscheduler.triggers.cron import CronTrigger

from alerting.slack import get_alerter
from collectors import ALL_COLLECTORS
from config.settings import settings
from enrichment.geoip import get_enricher
from enrichment.mitre_mapper import MitreMapper
from storage.database import AsyncSessionLocal
from storage.models import CollectionRun, IOC, Threat

log = logging.getLogger(__name__)

_scheduler: Optional[AsyncIOScheduler] = None


# ── Full collection cycle ─────────────────────────────────────
async def run_collection_cycle() -> None:
    """Run all collectors sequentially, then enrich results."""
    log.info("=== CTI Collection Cycle Starting [%s] ===",
             datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))

    alerter = get_alerter()

    for CollectorCls in ALL_COLLECTORS:
        collector_name = CollectorCls.SOURCE_NAME
        try:
            async with AsyncSessionLocal() as db:
                collector = CollectorCls(db)
                run = await collector.run()

                # Alert on failure
                if run.status == "FAILED" and run.error_msg:
                    await alerter.alert_collection_failure(collector_name, run.error_msg)

                # Alert on IOC spike
                if run.iocs_new > 1000:
                    await alerter.alert_ioc_spike(
                        ioc_type="mixed",
                        count=run.iocs_new,
                        source=collector_name,
                    )

                # Alert for critical/high threats
                if run.status == "SUCCESS" and run.threats_new > 0:
                    await _alert_new_threats(db, alerter, collector_name)

        except Exception as exc:
            log.error("Collector %s crashed: %s", collector_name, exc, exc_info=True)
            await alerter.alert_collection_failure(collector_name, str(exc))

    # GeoIP enrichment pass
    await run_geoip_enrichment()

    # MITRE technique mapping pass
    await run_mitre_enrichment()

    log.info("=== CTI Collection Cycle Complete ===")


async def _alert_new_threats(db, alerter, source: str) -> None:
    """Alert Slack for any CRITICAL or HIGH threats from this run."""
    from sqlalchemy import select, desc
    from datetime import timedelta

    cutoff = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    stmt = (
        select(Threat)
        .where(
            Threat.source == source,
            Threat.severity.in_(["CRITICAL", "HIGH"]),
            Threat.collected_at >= cutoff - timedelta(minutes=5),
        )
        .order_by(desc(Threat.cvss_score))
        .limit(5)
    )
    threats = (await db.execute(stmt)).scalars().all()
    for t in threats:
        await alerter.alert_threat(t)


# ── GeoIP Enrichment ─────────────────────────────────────────
async def run_geoip_enrichment() -> None:
    if not settings.enrichment_enabled:
        return
    log.info("Running GeoIP enrichment pass …")
    try:
        from sqlalchemy import select
        async with AsyncSessionLocal() as db:
            # Get un-enriched IP IOCs
            stmt = (
                select(IOC.value)
                .where(IOC.ioc_type == "ip", IOC.geo_country.is_(None))
                .limit(500)
            )
            ip_values = (await db.execute(stmt)).scalars().all()
            if not ip_values:
                return

            enricher = get_enricher()
            geo_map = await enricher.enrich_ips(list(ip_values))

            # Update records
            for ip, geo_data in geo_map.items():
                stmt2 = select(IOC).where(IOC.ioc_type == "ip", IOC.value == ip)
                ioc = (await db.execute(stmt2)).scalar_one_or_none()
                if ioc:
                    for k, v in geo_data.items():
                        if v and hasattr(ioc, k):
                            setattr(ioc, k, v)

            await db.commit()
            log.info("GeoIP: enriched %d IP IOCs", len(geo_map))
    except Exception as exc:
        log.warning("GeoIP enrichment failed: %s", exc)


# ── MITRE Mapping ─────────────────────────────────────────────
async def run_mitre_enrichment() -> None:
    if not settings.enrichment_enabled:
        return
    log.info("Running MITRE technique mapping pass …")
    try:
        from sqlalchemy import select, or_
        async with AsyncSessionLocal() as db:
            stmt = (
                select(IOC)
                .where(
                    or_(
                        IOC.mitre_techniques.is_(None),
                        IOC.mitre_techniques == [],
                    ),
                    IOC.malware_family.isnot(None),
                )
                .limit(2000)
            )
            iocs = (await db.execute(stmt)).scalars().all()
            mapper = MitreMapper()
            updated = 0
            for ioc in iocs:
                techs = mapper.map_techniques(
                    malware_family=ioc.malware_family,
                    tags=ioc.tags,
                    description=ioc.description,
                    threat_category=ioc.threat_category,
                )
                if techs:
                    ioc.mitre_techniques = techs
                    updated += 1

            await db.commit()
            log.info("MITRE mapping: updated %d IOCs", updated)
    except Exception as exc:
        log.warning("MITRE enrichment failed: %s", exc)


# ── IOC Retention Cleanup ─────────────────────────────────────
async def run_ioc_cleanup() -> None:
    """Delete IOCs whose last_seen is older than IOC_RETENTION_DAYS.
    No-op when IOC_RETENTION_DAYS is not configured.
    Scheduled daily at 03:00 UTC.
    """
    if not settings.ioc_retention_days:
        return  # retention not configured — keep everything

    from datetime import timedelta
    from sqlalchemy import delete

    cutoff = datetime.now(timezone.utc) - timedelta(days=settings.ioc_retention_days)
    log.info(
        "IOC retention cleanup: removing IOCs last_seen before %s (>%d days old) …",
        cutoff.strftime("%Y-%m-%d"), settings.ioc_retention_days,
    )
    try:
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                delete(IOC).where(IOC.last_seen < cutoff)
            )
            await db.commit()
            log.info(
                "IOC retention cleanup: deleted %d expired IOCs", result.rowcount
            )
    except Exception as exc:
        log.warning("IOC retention cleanup failed: %s", exc)


# ── Daily Summary ─────────────────────────────────────────────
async def send_daily_summary() -> None:
    """Send Slack daily digest at 08:00."""
    try:
        from sqlalchemy import select, func
        async with AsyncSessionLocal() as db:
            total_threats = (await db.execute(select(func.count(Threat.id)))).scalar_one()
            total_iocs    = (await db.execute(select(func.count(IOC.id)))).scalar_one()
            critical      = (await db.execute(
                select(func.count(Threat.id)).where(Threat.severity == "CRITICAL")
            )).scalar_one()
            exploited     = (await db.execute(
                select(func.count(Threat.id)).where(Threat.is_actively_exploited == True)
            )).scalar_one()

            # Source breakdown (all time)
            src_rows = (await db.execute(
                select(Threat.source, func.count(Threat.id).label("c"))
                .group_by(Threat.source)
            )).all()

        await get_alerter().send_daily_summary(
            total_threats=total_threats,
            new_threats=0,
            total_iocs=total_iocs,
            new_iocs=0,
            critical_count=critical,
            actively_exploited=exploited,
            top_sources={r.source: r.c for r in src_rows},
        )
    except Exception as exc:
        log.warning("Daily summary failed: %s", exc)


# ── Scheduler lifecycle ───────────────────────────────────────
def start_scheduler() -> AsyncIOScheduler:
    global _scheduler
    if _scheduler and _scheduler.running:
        return _scheduler

    _scheduler = AsyncIOScheduler(timezone="UTC")

    # Main collection job — every N hours
    _scheduler.add_job(
        run_collection_cycle,
        trigger=IntervalTrigger(hours=settings.collect_interval_hours),
        id="collection_cycle",
        name="CTI Collection Cycle",
        replace_existing=True,
        max_instances=1,
        misfire_grace_time=300,
    )

    # Daily summary at 08:00 UTC
    _scheduler.add_job(
        send_daily_summary,
        trigger=CronTrigger(hour=8, minute=0, timezone="UTC"),
        id="daily_summary",
        name="Daily Slack Summary",
        replace_existing=True,
    )

    # IOC retention cleanup at 03:00 UTC (no-op if IOC_RETENTION_DAYS not set)
    _scheduler.add_job(
        run_ioc_cleanup,
        trigger=CronTrigger(hour=3, minute=0, timezone="UTC"),
        id="ioc_cleanup",
        name="IOC Retention Cleanup",
        replace_existing=True,
    )

    _scheduler.start()
    log.info(
        "Scheduler started. Collection every %dh. Next run: %s",
        settings.collect_interval_hours,
        _scheduler.get_job("collection_cycle").next_run_time,
    )
    return _scheduler


def stop_scheduler() -> None:
    global _scheduler
    if _scheduler and _scheduler.running:
        _scheduler.shutdown(wait=False)
        log.info("Scheduler stopped.")


async def trigger_immediate_collection() -> None:
    """Manually trigger a collection cycle (e.g., from CLI)."""
    log.info("Manual collection trigger …")
    await run_collection_cycle()
