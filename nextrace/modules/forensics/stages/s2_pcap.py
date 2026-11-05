"""Stage 2 — PCAP processing: P4 parser + FlowAssembler, with Zeek enrichment.

Baseline (always): the shared packet decoder and ``FlowAssembler`` owned by Person 4 produce the flow
table under a packet budget and a flow budget, so one job has a bounded memory envelope.

Enrichment (when Zeek is installed and enabled): Zeek is run once on the same capture; its conn UIDs
are attached to the P4 flows, and its dns/ssl/http/files logs give the names and file hashes that
later stages need. If Zeek is missing or fails, the job continues on the baseline and the report says
so in ``limitations`` (unless ``zeek_required`` is set).
"""
from __future__ import annotations

import csv
import gzip
import io
import logging
from pathlib import Path
from typing import Any
from uuid import UUID

from nextrace.contracts.v1 import FlowRecordV1
from nextrace.modules.forensics.context import ForensicContext
from nextrace.modules.forensics.zeek import ZeekRunner, attach_uids, hashes_from_bundle, names_from_bundle
from nextrace.parsing.decode import decode
from nextrace.parsing.flows import FlowAssembler
from nextrace.storage import pcap as pcapmod
from nextrace.storage.object_store import LocalObjectStore

log = logging.getLogger(__name__)


def flows_from_pcap(path: Path, sensor_id: UUID, budget_packets: int = 5_000_000, budget_flows: int = 500_000) -> tuple[list[FlowRecordV1], dict[str, Any]]:
    """Bounded flow extraction with the P4-owned parser. Returns flows sorted by ``ts_start`` and parse stats."""
    asm = FlowAssembler()
    flows: list[FlowRecordV1] = []
    n = 0
    truncated_packets = truncated_flows = False
    info = pcapmod.scan(path)
    link_default = info.link_type or 1

    def take(new: list[FlowRecordV1]) -> bool:
        nonlocal truncated_flows
        if budget_flows > 0 and len(flows) + len(new) > budget_flows:
            flows.extend(new[: max(0, budget_flows - len(flows))])
            truncated_flows = True
            return False
        flows.extend(new)
        return True

    for ts, data, wirelen, link in pcapmod.iter_packets(path):
        n += 1
        if budget_packets > 0 and n > budget_packets:
            truncated_packets = True
            n -= 1
            break
        new = asm.feed(decode(ts, data, wirelen, link if link is not None else link_default, sensor_id))
        if new and not take(new):
            break
    if not (truncated_flows or truncated_packets):
        take(asm.flush())
    flows.sort(key=lambda f: f.ts_start)
    return flows, {"packets": n, "flows_extracted": len(flows), "malformed": asm.stats.skipped_malformed, "non_ip": asm.stats.skipped_non_ip,
                   "truncated_at_packet_budget": int(truncated_packets), "truncated_at_flow_budget": int(truncated_flows),
                   "truncated_at_budget": int(truncated_packets or truncated_flows)}


class PcapProcessingStage:
    name = "pcap_processing"
    critical = True

    def __init__(self, packet_budget: int, flow_budget: int, zeek: ZeekRunner | None = None, zeek_required: bool = False):
        self.packet_budget = packet_budget
        self.flow_budget = flow_budget
        self.zeek = zeek
        self.zeek_required = zeek_required

    def applies(self, ctx: ForensicContext) -> bool:
        return True

    def run(self, ctx: ForensicContext) -> None:
        assert ctx.source_path is not None, "stage 1 must run first"
        pkt_budget = int(ctx.param("budget_packets", self.packet_budget))
        flw_budget = int(ctx.param("budget_flows", self.flow_budget))
        ctx.flows, parse_stats = flows_from_pcap(ctx.source_path, ctx.requested_by, pkt_budget, flw_budget)
        ctx.stats.update(parse_stats)
        if parse_stats["truncated_at_packet_budget"]:
            ctx.limit(f"analysis stopped at packet budget ({pkt_budget} packets); partial capture analysis only")
        if parse_stats["truncated_at_flow_budget"]:
            ctx.limit(f"analysis stopped at flow budget ({flw_budget} flows); partial capture analysis only")
        ctx.algorithms["pcap_processing"] = "p4_decoder+flow_assembler_v3"
        self._enrich(ctx)

    def _enrich(self, ctx: ForensicContext) -> None:
        if self.zeek is None or not bool(ctx.param("zeek", True)):
            ctx.limit("zeek enrichment disabled: no conn UIDs, names or file hashes available")
            ctx.stats["zeek"] = "disabled"
            return
        if not self.zeek.available():
            if self.zeek_required:
                raise RuntimeError("zeek is required but not installed")
            ctx.limit("zeek not installed: UID correlation, domain and hash IOC matching degraded to flow metadata")
            ctx.stats["zeek"] = "unavailable"
            return
        try:
            bundle = self.zeek.run(ctx.source_path, ctx.workdir / "zeek")  # type: ignore[arg-type]
        except Exception as e:  # noqa: BLE001 - enrichment failure degrades, never aborts
            if self.zeek_required:
                raise
            log.warning("zeek run failed: %s", e)
            ctx.limit(f"zeek run failed ({type(e).__name__}); analysis continued on P4 flows only")
            ctx.stats["zeek"] = "failed"
            return
        ctx.zeek = bundle
        ctx.flow_uids = attach_uids(ctx.flows, bundle)
        ctx.names = names_from_bundle(bundle)
        ctx.hashes = hashes_from_bundle(bundle)
        ctx.stats["zeek"] = "ok"
        ctx.stats["zeek_version"] = bundle.zeek_version
        ctx.stats["zeek_logs"] = bundle.counts()
        ctx.stats["flows_with_uid"] = len(ctx.flow_uids)
        ctx.algorithms["pcap_processing"] += "+zeek_uid_names_hashes"


class FlowExportStage:
    """Analysis kind ``flow_reconstruction``: gzip CSV of the flow table (with Zeek UID / Community ID when known)."""

    name = "flow_export"
    critical = False
    COLUMNS = ["ts_start", "ts_end", "uid", "community_id", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "service",
               "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "conn_state", "history"]

    def __init__(self, store: LocalObjectStore):
        self.store = store

    def applies(self, ctx: ForensicContext) -> bool:
        return ctx.wants("flow_reconstruction")

    def run(self, ctx: ForensicContext) -> None:
        by_uid = ctx.zeek.by_uid if ctx.zeek else {}
        out = ctx.workdir / "flows.csv.gz"
        with open(out, "wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
            tw = io.TextIOWrapper(gz, encoding="utf-8", newline="", write_through=True)
            w = csv.writer(tw)
            w.writerow(self.COLUMNS)
            for i, f in enumerate(ctx.flows):
                uid = ctx.flow_uids.get(i, "")
                cid = f.community_id or (by_uid.get(uid, {}).get("community_id") if uid else "") or ""
                w.writerow([f.ts_start.isoformat(), f.ts_end.isoformat() if f.ts_end else "", uid, cid, f.src_ip, f.src_port, f.dst_ip, f.dst_port,
                            f.proto, f.service or "", f.orig_bytes, f.resp_bytes, f.orig_pkts, f.resp_pkts, f.conn_state or "", f.history or ""])
            tw.flush()
            tw.detach()
        ref = self.store.put_path(out, "export")
        ctx.add_artifact(ref, "export", "application/gzip")
        ctx.algorithms["flow_reconstruction"] = "csv_gz_export_v3"
