"""
CTI Agent — Main Entry Point
Usage:
  python main.py serve          # Start the web server + scheduler
  python main.py collect        # Run one collection cycle immediately
  python main.py init-db        # Only initialise the database schema
"""
from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path

import uvicorn

from config.settings import settings

# ── Logging setup ──────────────────────────────────────────────
def setup_logging() -> None:
    log_dir = Path("logs")
    log_dir.mkdir(exist_ok=True)

    handlers = [logging.StreamHandler(sys.stdout)]
    try:
        handlers.append(
            logging.FileHandler(settings.log_file, encoding="utf-8")
        )
    except OSError:
        pass

    logging.basicConfig(
        level=getattr(logging, settings.log_level, logging.INFO),
        format="%(asctime)s | %(levelname)-8s | %(name)-30s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=handlers,
        force=True,
    )

    # Quieten noisy libs
    for noisy in ("httpx", "httpcore", "urllib3", "asyncio", "apscheduler.executors"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


# ── Command: serve ─────────────────────────────────────────────
def cmd_serve() -> None:
    """Start FastAPI + APScheduler."""
    from api.app import create_app
    from scheduler.scheduler import start_scheduler

    start_scheduler()
    app = create_app(run_initial_collection=True)

    uvicorn.run(
        app,
        host=settings.app_host,
        port=settings.app_port,
        log_level=settings.log_level.lower(),
        access_log=settings.debug,
        reload=False,
    )


# ── Command: collect ───────────────────────────────────────────
async def cmd_collect() -> None:
    """Run one collection cycle and exit."""
    from storage.database import init_db
    from scheduler.scheduler import trigger_immediate_collection

    await init_db()
    await trigger_immediate_collection()


# ── Command: init-db ───────────────────────────────────────────
async def cmd_init_db() -> None:
    from storage.database import init_db
    await init_db()
    print("✓ Database schema initialised.")


# ── Entrypoint ─────────────────────────────────────────────────
if __name__ == "__main__":
    setup_logging()
    log = logging.getLogger("main")

    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"

    log.info("CTI Agent v%s — command: %s", settings.app_version, cmd)

    if cmd == "serve":
        cmd_serve()
    elif cmd == "collect":
        asyncio.run(cmd_collect())
    elif cmd == "init-db":
        asyncio.run(cmd_init_db())
    else:
        print(f"Unknown command: {cmd!r}")
        print("Usage: python main.py [serve|collect|init-db]")
        sys.exit(1)
