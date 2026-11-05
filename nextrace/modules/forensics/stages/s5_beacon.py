"""Stage 5 — Beacon detection: median + MAD robust coefficient of variation.

For every (src, dst, dst_port, proto) tuple with enough connections the inter-arrival gaps are
summarised by the median and the median absolute deviation. ``robust_cv = MAD / median`` is scale-free
(0 = perfectly periodic) and, unlike mean/stdev, is not dragged by a few missed or delayed beacons.
Arithmetic CV is the fallback when robust statistics are disabled or cannot be computed.

A secondary signal in the RITA/AC-Hunter tradition, the dispersion of request sizes, is reported
and folded into confidence: C2 check-ins tend to send near-identical payloads. Ports that are
periodic by protocol design (DNS, NTP, mDNS, SSDP, NetBIOS) are skipped unless the caller overrides.
"""
from __future__ import annotations

import statistics
from collections import defaultdict
from datetime import datetime

from nextrace.contracts.forensics import ForensicFindingV1
from nextrace.modules.forensics.context import ForensicContext


def robust_stats(values: list[float]) -> tuple[float, float, float]:
    """(median, MAD, robust CV). Empty or non-positive median -> CV 1.0 (not periodic)."""
    if not values:
        return 0.0, 0.0, 1.0
    med = statistics.median(values)
    if med <= 0:
        return med, 0.0, 1.0
    mad = statistics.median([abs(v - med) for v in values])
    return med, mad, mad / med


class BeaconDetectionStage:
    name = "beacon_detection"
    critical = False

    def __init__(self, min_flows: int = 10, max_cv: float = 0.2, min_period_s: float = 1.0, ignore_ports: frozenset[int] = frozenset({53, 123, 5353, 1900, 137, 138})):
        self.min_flows, self.max_cv, self.min_period_s, self.ignore_ports = min_flows, max_cv, min_period_s, ignore_ports

    def applies(self, ctx: ForensicContext) -> bool:
        return ctx.wants("beacon_detection")

    def run(self, ctx: ForensicContext) -> None:
        min_flows = int(ctx.param("min_flows", self.min_flows))
        max_cv = float(ctx.param("max_cv", self.max_cv))
        min_period = float(ctx.param("min_period_s", self.min_period_s))
        use_robust = bool(ctx.param("use_robust", True))
        ignore = frozenset(int(p) for p in ctx.param("ignore_ports", list(self.ignore_ports)))

        groups: dict[tuple[str, str, int | None, int], list[int]] = defaultdict(list)
        for i, f in enumerate(ctx.flows):
            if f.dst_port in ignore:
                continue
            groups[(str(f.src_ip), str(f.dst_ip), f.dst_port, f.proto)].append(i)

        n_checked = 0
        for (s, d, port, proto), idxs in sorted(groups.items()):
            if len(idxs) < min_flows:
                continue
            n_checked += 1
            idxs.sort(key=lambda i: ctx.flows[i].ts_start)
            ts: list[datetime] = [ctx.flows[i].ts_start for i in idxs]
            gaps = [(b - a).total_seconds() for a, b in zip(ts, ts[1:]) if (b - a).total_seconds() > 0]
            if len(gaps) < min_flows - 1:
                continue
            if use_robust:
                period, mad, cv = robust_stats(gaps)
                method = "median+MAD"
            else:
                period = statistics.fmean(gaps)
                mad = None
                cv = statistics.pstdev(gaps) / period if period else 1.0
                method = "mean+pstdev"
            if period < min_period or cv > max_cv:
                continue
            sizes = [float(ctx.flows[i].orig_bytes) for i in idxs]
            _, _, size_cv = robust_stats(sizes)
            size_cv = min(1.0, size_cv)
            # confidence: timing regularity (dominant) × size regularity (secondary); bounded [0, 0.95]
            conf = (1.0 - cv / max_cv) * 0.9 * (0.75 + 0.25 * (1.0 - size_cv))
            uids = [u for u in (ctx.flow_uids.get(i) for i in idxs) if u]
            stats_note = f"period={period:.1f}s, mad={mad:.2f}s, cv={cv:.3f}" if mad is not None else f"period={period:.1f}s, cv={cv:.3f}"
            ctx.add(ForensicFindingV1(
                seq=1, ts=ts[0], src_ip=s, dst_ip=d, technique_id="T1071", rule_id="beacon_detection.v1", confidence=round(max(0.0, min(0.95, conf)), 3),
                evidence_sha256=ctx.source_sha256,
                description=(f"periodic connections {s} -> {d}:{port}/{proto}: {len(idxs)} flows, {stats_note}, size_cv={size_cv:.3f}, method={method}"
                             + (f", zeek_uids={','.join(uids[:5])}" if uids else "")
                             + (f", names={','.join(sorted(ctx.names.get(d, []))[:3])}" if ctx.names.get(d) else ""))),
                uids=uids, context={"period_s": period, "cv": cv, "size_cv": size_cv, "flows": len(idxs), "dst_port": port})
        ctx.stats["beacon_tuples_checked"] = n_checked
        ctx.algorithms["beacon_detection"] = "median_mad_robust_cv+size_dispersion_v3"
