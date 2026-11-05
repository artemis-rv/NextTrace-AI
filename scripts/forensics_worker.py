"""Forensics worker: claims queued forensic jobs from PostgreSQL and keeps the MISP snapshot fresh.

Runs as its own container (docker/forensics) or as a plain process:

    python scripts/forensics_worker.py            # loop: run jobs, sync MISP every NEXTRACE_FORENSICS_MISP_SYNC_INTERVAL_S
    python scripts/forensics_worker.py --once     # run at most one queued job and exit
    python scripts/forensics_worker.py --misp-sync  # only refresh the IOC snapshot and exit

Database/object-store wiring comes from the shared ``nextrace.config.Settings`` (NEXTRACE_DATABASE_URL,
NEXTRACE_OBJECT_STORE_ROOT); forensics knobs from ``ForensicSettings`` (NEXTRACE_FORENSICS_*).
"""
from __future__ import annotations

import argparse
import logging
import signal
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nextrace.config import get_settings  # noqa: E402
from nextrace.core.composition import default_conn_factory  # noqa: E402
from nextrace.core.logging import configure_logging  # noqa: E402
from nextrace.modules.forensics.engine import DbForensicEngine  # noqa: E402
from nextrace.modules.forensics.settings import get_forensic_settings  # noqa: E402
from nextrace.storage.object_store import LocalObjectStore  # noqa: E402

log = logging.getLogger("nextrace.forensics.worker")


def build_engine() -> DbForensicEngine:
    settings = get_settings()
    store = LocalObjectStore(settings.object_store_root)
    return DbForensicEngine(default_conn_factory(), store, settings=get_forensic_settings())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--once", action="store_true", help="run at most one job and exit")
    ap.add_argument("--misp-sync", action="store_true", help="refresh the MISP IOC snapshot and exit")
    args = ap.parse_args(argv)

    try:
        s = get_settings()
        configure_logging(s.log_level, s.log_json)
    except Exception:  # noqa: BLE001 - logging must never block the worker
        logging.basicConfig(level=logging.INFO)
    fs = get_forensic_settings()
    fs.work_root.mkdir(parents=True, exist_ok=True)
    engine = build_engine()

    if args.misp_sync:
        res = engine.sync_misp()
        log.info("misp sync: %s", res or "disabled (NEXTRACE_FORENSICS_MISP_URL/KEY unset)")
        return 0 if res else 2

    stop = False

    def _stop(*_: object) -> None:
        nonlocal stop
        stop = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, _stop)

    last_sync = 0.0
    log.info("forensics worker started (zeek=%s, misp=%s)", fs.zeek_enabled, bool(fs.misp_url))
    while not stop:
        if fs.misp_url and time.monotonic() - last_sync >= fs.misp_sync_interval_s:
            try:
                log.info("misp sync: %s", engine.sync_misp())
            except Exception as e:  # noqa: BLE001 - stale intelligence is a limitation, not an outage
                log.warning("misp sync failed: %s", e)
            last_sync = time.monotonic()
        try:
            st = engine.run_next()
        except Exception as e:  # noqa: BLE001 - DB hiccup: back off and retry
            log.error("run_next failed: %s", e)
            st = None
            time.sleep(fs.worker_poll_s * 5)
        if st is not None:
            log.info("job %s -> %s (%d findings)", st.analysis_id, st.status, st.finding_count)
            if args.once:
                return 0
            continue
        if args.once:
            return 0
        time.sleep(fs.worker_poll_s)
    log.info("forensics worker stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
