"""Forensics-only runtime configuration (owner: Person 3).

Every value comes from the environment with the prefix ``NEXTRACE_FORENSICS_``. The module never reads
the central ``nextrace.config.Settings`` so the forensics worker can be deployed as its own container
with its own knobs (Zeek, MISP, budgets) while the database/object-store wiring still comes from the
shared settings through ``nextrace.core.composition``.

Values marked RESEARCH REQUIRED are operating parameters with published defaults (Zeek scan policy,
Jung et al. TRW, RITA-style beaconing) that have not been validated on this platform's data.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class ForensicSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="NEXTRACE_FORENSICS_", env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # ---- budgets (memory envelope of one job) ---------------------------------------------------
    packet_budget: int = Field(default=5_000_000, ge=1)
    flow_budget: int = Field(default=500_000, ge=1)
    worker_poll_s: float = Field(default=2.0, ge=0.1, le=60)
    work_root: Path = Field(default=Path("./var/forensics"), description="scratch + MISP cache directory")

    # ---- Zeek (stage 2 enrichment, stage 4 notices, stage 6 UID correlation) -------------------
    zeek_enabled: bool = Field(default=True, description="use Zeek when the binary is present; P4 parser is always the baseline")
    zeek_bin: str = Field(default="zeek")
    zeek_timeout_s: int = Field(default=900, ge=10, le=86400)
    zeek_scripts: str = Field(
        default="protocols/conn/community-id-logging frameworks/files/hash-all-files",
        description="space-separated Zeek scripts/packages loaded after the base scripts; the container adds nextrace.zeek")
    zeek_required: bool = Field(default=False, description="fail the job (instead of degrading) when Zeek is unavailable")

    # ---- MISP (stage 3 intelligence, stage 7 context) -------------------------------------------
    misp_url: str | None = Field(default=None, description="https://misp.example.org (no trailing slash)")
    misp_key: SecretStr | None = Field(default=None)
    misp_verify_ssl: bool = Field(default=True)
    misp_timeout_s: int = Field(default=120, ge=5, le=3600)
    misp_last: str = Field(default="90d", pattern=r"^[0-9]+[dhm]$", description="MISP restSearch 'last' window for the sync")
    misp_attribute_limit: int = Field(default=200_000, ge=1)
    misp_page_size: int = Field(default=5_000, ge=100, le=50_000)
    misp_sync_interval_s: int = Field(default=3600, ge=60)
    misp_snapshot_max_age_s: int = Field(default=2 * 86400, ge=60, description="older snapshots are used but reported as stale")
    misp_push_sightings: bool = Field(default=False, description="opt-in: report IOC matches back to MISP as sightings")

    # ---- stage 4: scan detection (Zeek scan policy thresholds + TRW, RESEARCH REQUIRED) ---------
    scan_window_s: float = Field(default=300.0, gt=0, description="Zeek Scan::*_interval default is 5 min")
    scan_min_ports: int = Field(default=15, ge=2, description="Zeek Scan::port_scan_threshold default")
    scan_min_hosts: int = Field(default=25, ge=2, description="Zeek Scan::addr_scan_threshold default")
    trw_theta0: float = Field(default=0.8, gt=0, lt=1, description="P(success | benign), Jung et al. 2004")
    trw_theta1: float = Field(default=0.2, gt=0, lt=1, description="P(success | scanner), Jung et al. 2004")
    trw_alpha: float = Field(default=0.01, gt=0, lt=1, description="target false-positive rate")
    trw_beta: float = Field(default=0.99, gt=0, lt=1, description="target detection rate")

    # ---- stage 5: beacon detection (RESEARCH REQUIRED) ------------------------------------------
    beacon_min_flows: int = Field(default=10, ge=3)
    beacon_max_cv: float = Field(default=0.2, gt=0, le=1.0, description="robust CV = MAD/median threshold")
    beacon_min_period_s: float = Field(default=1.0, ge=0)
    beacon_ignore_ports: str = Field(default="53,123,5353,1900,137,138", description="protocol-periodic ports excluded by default")

    # ---- stage 6/7 -----------------------------------------------------------------------------
    correlation_window_s: float = Field(default=60.0, gt=0)
    sequence_window_s: float = Field(default=3600.0, gt=0, description="recon -> C2-like sequence window")
    timeline_max_hosts: int = Field(default=500, ge=1)

    # ---- stage 7: hypothesis validation (abduction + Bayesian LR with visibility; RESEARCH REQUIRED) -
    hypothesis_enabled: bool = Field(default=True)
    internal_nets: str = Field(default="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,fc00::/7,fe80::/10",
                               description="networks treated as internal (comma separated CIDRs)")
    hyp_supported: float = Field(default=0.8, gt=0, lt=1, description="posterior at or above which a hypothesis is 'supported'")
    hyp_plausible: float = Field(default=0.5, gt=0, lt=1)
    hyp_refuted: float = Field(default=0.05, gt=0, lt=1, description="posterior at or below which a well-observed hypothesis is 'refuted'")
    hyp_lookback_s: float = Field(default=3600.0, gt=0, description="how far before first suspicious activity initial access is looked for")
    hyp_beacon_reference_period_s: float = Field(default=60.0, gt=0, description="beacon period assumed when judging whether a capture is long enough")
    hyp_upload_bytes: int = Field(default=10_000_000, ge=1, description="outbound volume to one peer that counts as a large upload")
    hyp_upload_ratio: float = Field(default=5.0, ge=1, description="minimum out/in byte ratio for a large upload")
    hyp_time_tolerance_s: float = Field(default=300.0, ge=0, description="clock/ordering tolerance for the time-order check")
    hyp_max: int = Field(default=200, ge=1)
    hyp_max_rounds: int = Field(default=3, ge=1, le=10, description="lateral-movement hops of compromise propagation")

    @property
    def beacon_ignore_port_set(self) -> frozenset[int]:
        return frozenset(int(p) for p in self.beacon_ignore_ports.split(",") if p.strip())

    @property
    def misp_snapshot_path(self) -> Path:
        return self.work_root / "misp_snapshot.json"


@lru_cache(maxsize=1)
def get_forensic_settings() -> ForensicSettings:
    return ForensicSettings()
