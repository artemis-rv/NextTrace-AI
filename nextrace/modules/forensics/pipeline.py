"""Forensic stage pipeline (owner: Person 3).

``ForensicPipeline`` runs an ordered list of stages over one ``ForensicContext``. Critical stages
(validation, pcap processing, report) abort the job on failure; every other stage is isolated: its
exception becomes a ``limitation`` line and the next stage still runs. Stage timings are recorded in
``ctx.stats["stage_timings"]`` so the report shows where the time went.

``default_pipeline`` wires the production order; tests and experiments build their own list.
"""
from __future__ import annotations

import logging
import time
from typing import Callable, Sequence

from nextrace.modules.forensics.context import ForensicContext
from nextrace.modules.forensics.settings import ForensicSettings
from nextrace.modules.forensics.stages import (BeaconDetectionStage, EvidenceValidationStage, FlowExportStage, HypothesisValidationStage, IocMatchingStage, PcapProcessingStage,
                                               PrioritizationStage, ReportStage, ScanDetectionStage, Stage, TimelineStage)
from nextrace.modules.forensics.zeek import ZeekRunner
from nextrace.storage.object_store import LocalObjectStore, ObjectRef

log = logging.getLogger(__name__)
KNOWN_ANALYSES = {"flow_reconstruction", "scan_detection", "beacon_detection", "ioc_match", "timeline"}


class ForensicPipeline:
    def __init__(self, stages: Sequence[Stage]):
        self.stages = list(stages)

    @property
    def names(self) -> list[str]:
        return [s.name for s in self.stages]

    def run(self, ctx: ForensicContext) -> ForensicContext:
        timings: dict[str, float] = {}
        ctx.stats["stage_timings_ms"] = timings
        for a in ctx.analyses:
            if a not in KNOWN_ANALYSES:
                ctx.limit(f"analysis '{a}' is not implemented")
        for st in self.stages:
            if not st.applies(ctx):
                continue
            t0 = time.perf_counter()
            try:
                st.run(ctx)
            except Exception as e:  # noqa: BLE001 - isolation is the point
                if st.critical:
                    raise
                log.warning("forensics stage %s failed: %s", st.name, e)
                ctx.limit(f"stage '{st.name}' failed: {type(e).__name__}")
            finally:
                timings[st.name] = round((time.perf_counter() - t0) * 1000, 1)
        return ctx


def default_pipeline(store: LocalObjectStore, settings: ForensicSettings, resolve_object: Callable[[str], ObjectRef | None] | None = None,
                     zeek: ZeekRunner | None = None) -> ForensicPipeline:
    if zeek is None and settings.zeek_enabled:
        zeek = ZeekRunner(settings.zeek_bin, settings.zeek_scripts, settings.zeek_timeout_s)
    return ForensicPipeline([
        EvidenceValidationStage(store),
        PcapProcessingStage(settings.packet_budget, settings.flow_budget, zeek=zeek, zeek_required=settings.zeek_required),
        FlowExportStage(store),
        IocMatchingStage(store, resolve_object, settings.misp_snapshot_path, settings.misp_snapshot_max_age_s),
        ScanDetectionStage(settings.scan_window_s, settings.scan_min_ports, settings.scan_min_hosts, settings.trw_theta0, settings.trw_theta1, settings.trw_alpha, settings.trw_beta),
        BeaconDetectionStage(settings.beacon_min_flows, settings.beacon_max_cv, settings.beacon_min_period_s, settings.beacon_ignore_port_set),
        TimelineStage(settings.timeline_max_hosts, settings.correlation_window_s, settings.sequence_window_s),
        *([HypothesisValidationStage(store, settings.internal_nets, settings.hyp_supported, settings.hyp_plausible, settings.hyp_refuted,
                                     settings.hyp_lookback_s, settings.hyp_beacon_reference_period_s, settings.beacon_min_flows,
                                     settings.hyp_upload_bytes, settings.hyp_upload_ratio, settings.hyp_time_tolerance_s, settings.hyp_max,
                                     settings.hyp_max_rounds)] if settings.hypothesis_enabled else []),
        PrioritizationStage(),
        ReportStage(store),
    ])
