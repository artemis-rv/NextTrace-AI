"""Shared state passed through the forensic stages (owner: Person 3).

A stage reads what earlier stages produced and appends to it; nothing else is shared. Findings are
wrapped in ``FindingEntry`` so that stage-private evidence (Zeek UIDs, matched indicators, MISP
context) travels with the contract finding without changing the contract.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import UUID

from nextrace.contracts.forensics import ForensicArtifactV1, ForensicFindingV1
from nextrace.contracts.v1 import FlowRecordV1
from nextrace.storage.object_store import ObjectRef

if TYPE_CHECKING:  # pragma: no cover - typing only
    from nextrace.modules.forensics.misp import IocSnapshot
    from nextrace.modules.forensics.zeek import ZeekBundle

TOOL = "nextrace-forensics"
TOOL_VERSION = "3.0.0"


@dataclass
class FindingEntry:
    finding: ForensicFindingV1
    uids: list[str] = field(default_factory=list)          # Zeek conn UIDs backing the finding
    indicators: list[str] = field(default_factory=list)    # matched IOC values (stage 3)
    context: dict[str, Any] = field(default_factory=dict)  # MISP context, correlation links, stage notes

    @property
    def rule(self) -> str:
        return self.finding.rule_id.split(".")[0]


@dataclass
class ForensicContext:
    analysis_id: UUID
    requested_by: UUID
    investigation_id: UUID | None
    analyses: list[str]
    params: dict[str, Any]
    workdir: Path
    source_ref: ObjectRef
    source_sha256: str

    # stage 1 / 2 outputs
    source_path: Path | None = None
    flows: list[FlowRecordV1] = field(default_factory=list)
    flow_uids: dict[int, str] = field(default_factory=dict)        # flow index -> Zeek UID
    zeek: "ZeekBundle | None" = None
    names: dict[str, set[str]] = field(default_factory=dict)       # ip -> observed names (SNI, Host, DNS answers)
    hashes: dict[str, dict[str, Any]] = field(default_factory=dict)  # file hash -> {uid, ts, ...} from Zeek files.log

    # stage 3 input
    ioc: "IocSnapshot | None" = None

    # stage 3..7 outputs
    findings: list[FindingEntry] = field(default_factory=list)
    priority: list[dict[str, Any]] = field(default_factory=list)

    # stage 8 outputs
    artifacts: list[ForensicArtifactV1] = field(default_factory=list)
    artifact_refs: list[tuple[ObjectRef, str, str]] = field(default_factory=list)  # (ref, kind, media_type) for DB registration
    report_ref: ObjectRef | None = None
    report_summary: dict[str, Any] = field(default_factory=dict)

    # bookkeeping
    limitations: list[str] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    algorithms: dict[str, str] = field(default_factory=dict)

    def wants(self, analysis: str) -> bool:
        return analysis in self.analyses

    def param(self, key: str, default: Any) -> Any:
        v = self.params.get(key)
        return default if v is None else v

    def limit(self, text: str) -> None:
        if text not in self.limitations:
            self.limitations.append(text)

    def add(self, finding: ForensicFindingV1, *, uids: list[str] | None = None, indicators: list[str] | None = None,
            context: dict[str, Any] | None = None) -> FindingEntry:
        e = FindingEntry(finding, list(uids or []), list(indicators or []), dict(context or {}))
        self.findings.append(e)
        return e

    def add_artifact(self, ref: ObjectRef, kind: str, media_type: str, tool: str = TOOL, tool_version: str = TOOL_VERSION) -> ForensicArtifactV1:
        art = ForensicArtifactV1(sha256=ref.hex, size_bytes=ref.size_bytes, media_type=media_type, kind=kind,  # type: ignore[arg-type]
                                 derived_from_sha256=self.source_sha256, tool=tool, tool_version=tool_version,
                                 produced_at=datetime.now(timezone.utc))
        self.artifacts.append(art)
        self.artifact_refs.append((ref, kind, media_type))
        return art

    def uids_for_flow(self, index: int) -> list[str]:
        uid = self.flow_uids.get(index)
        return [uid] if uid else []

    def finalize_sequence(self) -> None:
        """Stable sort by event time (ties keep insertion order) and number findings 1..n. Idempotent."""
        self.findings.sort(key=lambda e: e.finding.ts)
        for i, e in enumerate(self.findings, start=1):
            if e.finding.seq != i:
                e.finding = e.finding.model_copy(update={"seq": i})
