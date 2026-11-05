"""Stage 6 — Timeline reconstruction: stable event-time ordering + rule-based correlation on Zeek UIDs.

Timeline entries (``timeline.v1``): first activity of every host (bounded), Zeek notices and weird
events when present. Ordering is a *stable* sort on event time, then on source rank, then insertion
order, so two runs over the same evidence give byte-identical timelines.

Correlation entries (``timeline_correlation.v1``) are observations, never causal claims:
  R1 shared UID       two findings from different rules cite the same Zeek connection,
  R2 host proximity   an IOC match and a scan/beacon on the same source within ``correlation_window_s``,
  R3 recon → C2-like  a scan from X followed by a beacon from X within ``sequence_window_s``.
Each correlation records the linked findings in ``context["links"]`` so stage 7 can reward corroboration.
"""
from __future__ import annotations

from datetime import datetime, timezone
from itertools import combinations
from typing import Any

from nextrace.contracts.forensics import ForensicFindingV1
from nextrace.modules.forensics.context import FindingEntry, ForensicContext

SOURCE_RANK = {"first_activity": 0, "zeek_notice": 1, "zeek_weird": 2}


class TimelineStage:
    name = "timeline"
    critical = False

    def __init__(self, max_hosts: int = 500, correlation_window_s: float = 60.0, sequence_window_s: float = 3600.0, max_zeek_events: int = 500):
        self.max_hosts, self.correlation_window_s, self.sequence_window_s, self.max_zeek_events = max_hosts, correlation_window_s, sequence_window_s, max_zeek_events

    def applies(self, ctx: ForensicContext) -> bool:
        return ctx.wants("timeline")

    def run(self, ctx: ForensicContext) -> None:
        max_hosts = int(ctx.param("max_hosts", self.max_hosts))
        corr_w = float(ctx.param("correlation_window_s", self.correlation_window_s))
        seq_w = float(ctx.param("sequence_window_s", self.sequence_window_s))

        events: list[tuple[datetime, int, int, ForensicFindingV1, list[str]]] = []  # (ts, source rank, insertion order, finding, uids)
        first: dict[str, int] = {}
        for i, f in enumerate(ctx.flows):
            for ip in (str(f.src_ip), str(f.dst_ip)):
                first.setdefault(ip, i)
        for ip, i in sorted(first.items(), key=lambda kv: (ctx.flows[kv[1]].ts_start, kv[0]))[:max_hosts]:
            events.append((ctx.flows[i].ts_start, 0, len(events), ForensicFindingV1(seq=1, ts=ctx.flows[i].ts_start, src_ip=ip, rule_id="timeline.v1",
                                                                                     description=f"first activity of {ip}"), ctx.uids_for_flow(i)))
        if ctx.zeek is not None:
            for kind, rows in (("zeek_notice", ctx.zeek.notice), ("zeek_weird", ctx.zeek.weird)):
                for r in rows[: self.max_zeek_events]:
                    if not r.get("ts"):
                        continue
                    ts = datetime.fromtimestamp(float(r["ts"]), tz=timezone.utc)
                    what = r.get("note") or r.get("name") or kind
                    src = r.get("src") or r.get("id.orig_h")
                    dst = r.get("dst") or r.get("id.resp_h")
                    events.append((ts, SOURCE_RANK[kind], len(events), ForensicFindingV1(
                        seq=1, ts=ts, src_ip=str(src) if src else None, dst_ip=str(dst) if dst else None, rule_id="timeline.v1",
                        description=f"{kind.replace('_', ' ')} {what}: {str(r.get('msg') or r.get('addl') or '')[:300]}".strip()),
                        [str(r["uid"])] if r.get("uid") else []))
        events.sort(key=lambda e: (e[0], e[1], e[2]))  # stable: equal keys keep insertion order
        for ts, _, _, finding, uids in events:
            ctx.add(finding, uids=uids)

        n_corr = self._correlate(ctx, corr_w, seq_w)
        ctx.stats["timeline_events"] = len(events)
        ctx.stats["timeline_correlations"] = n_corr
        ctx.algorithms["timeline"] = "stable_event_time_sort+uid_rule_correlation_v3"

    # -- correlation rules ----------------------------------------------------------------------
    def _correlate(self, ctx: ForensicContext, corr_w: float, seq_w: float) -> int:
        detections = [e for e in ctx.findings if e.rule in ("ioc_match", "scan_detection", "beacon_detection")]
        out: list[tuple[datetime, dict[str, Any]]] = []
        emitted: set[tuple[str, int, int]] = set()

        def emit(rule: str, a: FindingEntry, b: FindingEntry, text: str, ts: datetime) -> None:
            key = (rule, min(id(a), id(b)), max(id(a), id(b)))
            if key in emitted:
                return
            emitted.add(key)
            links = [a.finding.rule_id, b.finding.rule_id]
            a.context.setdefault("corroborated_by", []).append(rule)
            b.context.setdefault("corroborated_by", []).append(rule)
            out.append((ts, {"src_ip": a.finding.src_ip, "dst_ip": a.finding.dst_ip, "rule": rule, "links": links, "text": text,
                             "uids": sorted(set(a.uids) & set(b.uids)) or sorted(set(a.uids[:3] + b.uids[:3]))}))

        # R1: shared Zeek UID across different rules
        by_uid: dict[str, list[FindingEntry]] = {}
        for e in detections:
            for u in e.uids:
                by_uid.setdefault(u, []).append(e)
        for uid, entries in sorted(by_uid.items()):
            for a, b in combinations(entries, 2):
                if a.rule != b.rule:
                    emit("R1_shared_uid", a, b, f"{a.finding.rule_id} and {b.finding.rule_id} cite the same Zeek connection {uid}", max(a.finding.ts, b.finding.ts))

        # R2: IOC match near a scan/beacon on the same source host
        iocs = [e for e in detections if e.rule == "ioc_match"]
        others = [e for e in detections if e.rule in ("scan_detection", "beacon_detection")]
        for a in iocs:
            for b in others:
                if a.finding.src_ip and a.finding.src_ip == b.finding.src_ip:
                    delta = abs((b.finding.ts - a.finding.ts).total_seconds())
                    if delta <= corr_w:
                        emit("R2_host_proximity", a, b, f"IOC match and {b.finding.rule_id} on {a.finding.src_ip} within {delta:.1f}s (window={corr_w}s)", max(a.finding.ts, b.finding.ts))

        # R3: scan followed by beacon from the same source (recon → C2-like sequence)
        scans = [e for e in detections if e.rule == "scan_detection"]
        beacons = [e for e in detections if e.rule == "beacon_detection"]
        for a in scans:
            for b in beacons:
                delta = (b.finding.ts - a.finding.ts).total_seconds()
                if a.finding.src_ip == b.finding.src_ip and 0 <= delta <= seq_w:
                    emit("R3_recon_then_beacon", a, b, f"scan from {a.finding.src_ip} followed {delta:.0f}s later by periodic traffic to {b.finding.dst_ip} (T1046 -> T1071)", b.finding.ts)

        for ts, d in sorted(out, key=lambda x: x[0]):
            ctx.add(ForensicFindingV1(seq=1, ts=ts, src_ip=d["src_ip"], dst_ip=d["dst_ip"], rule_id="timeline_correlation.v1", confidence=None,
                                      description=f"[{d['rule']}] {d['text']}. Observation only, not causal."),
                    uids=d["uids"], context={"rule": d["rule"], "links": d["links"]})
        return len(out)
