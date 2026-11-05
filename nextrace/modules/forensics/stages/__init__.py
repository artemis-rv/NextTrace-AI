"""Forensic pipeline stages (owner: Person 3).

Each stage is one small class with ``name``, ``critical``, ``applies(ctx)`` and ``run(ctx)``. Replacing an
algorithm means replacing one file; the engine and the other stages do not change.

  1  EvidenceValidationStage   integrity + signature (fail-closed)
  2  PcapProcessingStage       P4 parser + FlowAssembler, Zeek enrichment (UIDs, names, hashes)
     FlowExportStage           optional flow table export (analysis kind ``flow_reconstruction``)
  3  IocMatchingStage          hash-set / CIDR / domain / file-hash matching against the MISP snapshot
  4  ScanDetectionStage        Zeek Scan:: notices + Threshold Random Walk (Jung et al. 2004)
  5  BeaconDetectionStage      median + MAD robust CV (arithmetic CV fallback)
  6  TimelineStage             stable event-time ordering + rule-based correlation keyed by Zeek UID
  7  HypothesisValidationStage abductive hypotheses for missing evidence, Bayesian LR with sensor visibility
  8  PrioritizationStage       weighted score × MISP context × corroboration × hypothesis support
  9  ReportStage               ForensicReportV1 + Markdown report TEMPLATE (to be completed later)
"""
from __future__ import annotations

from typing import Protocol, runtime_checkable

from nextrace.modules.forensics.context import ForensicContext


@runtime_checkable
class Stage(Protocol):
    name: str
    critical: bool  # a critical stage failure fails the job; others degrade and record a limitation

    def applies(self, ctx: ForensicContext) -> bool: ...

    def run(self, ctx: ForensicContext) -> None: ...


from nextrace.modules.forensics.stages.s1_validate import EvidenceValidationStage  # noqa: E402
from nextrace.modules.forensics.stages.s2_pcap import FlowExportStage, PcapProcessingStage  # noqa: E402
from nextrace.modules.forensics.stages.s3_ioc import IocMatchingStage  # noqa: E402
from nextrace.modules.forensics.stages.s4_scan import ScanDetectionStage  # noqa: E402
from nextrace.modules.forensics.stages.s5_beacon import BeaconDetectionStage  # noqa: E402
from nextrace.modules.forensics.stages.s6_timeline import TimelineStage  # noqa: E402
from nextrace.modules.forensics.stages.s7_hypothesis import HypothesisValidationStage  # noqa: E402
from nextrace.modules.forensics.stages.s8_prioritize import PrioritizationStage  # noqa: E402
from nextrace.modules.forensics.stages.s9_report import ReportStage  # noqa: E402

__all__ = ["Stage", "EvidenceValidationStage", "PcapProcessingStage", "FlowExportStage", "IocMatchingStage", "ScanDetectionStage",
           "BeaconDetectionStage", "TimelineStage", "HypothesisValidationStage", "PrioritizationStage", "ReportStage"]
