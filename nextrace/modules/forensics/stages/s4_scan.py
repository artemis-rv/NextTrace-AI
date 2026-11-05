"""Stage 4 — Port scan detection.

Two complementary sources, both well established, nothing invented here:

1. **Zeek scan policy** (``Scan::Port_Scan`` / ``Scan::Address_Scan`` notices from ``misc/scan`` on
   Zeek <6, or the ``zeek/ncsa/bro-simple-scan`` package on Zeek 6+): a source that *fails* to reach ≥15 distinct ports on one host, or ≥25
   distinct hosts on one port, within 5 minutes. When the notice log is present it is ingested as is.
2. **Threshold Random Walk** (Jung, Paxson, Berger, Balakrishnan, IEEE S&P 2004), the algorithm Bro/Zeek
   scan detection was built on: a sequential hypothesis test over the success/failure of a source's
   *first contact* to each distinct destination. It needs only a handful of observations to decide,
   is scale-free and has explicit false-positive / detection-rate targets (α, β). It runs on the P4
   flow table, so it works even without Zeek.

A source flagged by both gets one finding with raised confidence. Classification ("port scan" vs
"host sweep") uses the Zeek thresholds over the window around the TRW decision.
"""
from __future__ import annotations

import math
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from nextrace.contracts.forensics import ForensicFindingV1
from nextrace.contracts.v1 import FlowRecordV1
from nextrace.modules.forensics.context import ForensicContext

FAILED_STATES = frozenset({"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"})


def trw_decisions(flows: list[tuple[int, FlowRecordV1]], theta0: float, theta1: float, alpha: float, beta: float) -> tuple[int, int, bool, list[int]]:
    """Run the TRW walk over one source's flows (time-ordered).

    Returns (distinct destinations considered, failures, flagged, indices of flows in the walk up to the decision).
    Only the first contact to each (dst_ip, dst_port) counts, as in the paper. Log domain for stability.
    """
    eta1 = math.log(beta / alpha)
    eta0 = math.log((1 - beta) / (1 - alpha))
    up = math.log(theta1 / theta0)            # a success makes H1 less likely (theta1 < theta0)
    down = math.log((1 - theta1) / (1 - theta0))  # a failure makes H1 more likely
    lam = 0.0
    seen: set[tuple[str, int | None]] = set()
    walk: list[int] = []
    failures = 0
    for idx, f in flows:
        key = (str(f.dst_ip), f.dst_port)
        if key in seen:
            continue
        seen.add(key)
        walk.append(idx)
        if f.conn_state in FAILED_STATES or (f.conn_state is None and f.resp_pkts == 0):
            failures += 1
            lam += down
        else:
            lam += up
        if lam >= eta1:
            return len(seen), failures, True, walk
        if lam <= eta0:
            lam = 0.0  # benign so far: restart the walk (Jung et al. §4)
    return len(seen), failures, False, walk


class ScanDetectionStage:
    name = "scan_detection"
    critical = False

    def __init__(self, window_s: float = 300.0, min_ports: int = 15, min_hosts: int = 25,
                 theta0: float = 0.8, theta1: float = 0.2, alpha: float = 0.01, beta: float = 0.99):
        self.window_s, self.min_ports, self.min_hosts = window_s, min_ports, min_hosts
        self.theta0, self.theta1, self.alpha, self.beta = theta0, theta1, alpha, beta

    def applies(self, ctx: ForensicContext) -> bool:
        return ctx.wants("scan_detection")

    def run(self, ctx: ForensicContext) -> None:
        window_s = float(ctx.param("window_s", self.window_s))
        min_ports = int(ctx.param("min_ports", self.min_ports))
        min_hosts = int(ctx.param("min_hosts", self.min_hosts))
        flagged: dict[str, Any] = {}

        by_src: dict[str, list[tuple[int, FlowRecordV1]]] = defaultdict(list)
        for i, f in enumerate(ctx.flows):
            by_src[str(f.src_ip)].append((i, f))

        for src in sorted(by_src):
            items = by_src[src]
            n_dst, failures, hit, walk = trw_decisions(items, self.theta0, self.theta1, self.alpha, self.beta)
            if not hit:
                continue
            t0 = ctx.flows[walk[0]].ts_start
            w_items = [(i, f) for i, f in items if 0 <= (f.ts_start - t0).total_seconds() <= window_s]
            ports = {f.dst_port for _, f in w_items}
            hosts = {str(f.dst_ip) for _, f in w_items}
            failed = sum(1 for _, f in w_items if f.conn_state in FAILED_STATES or (f.conn_state is None and f.resp_pkts == 0))
            ratio = failed / len(w_items) if w_items else 0.0
            kind = "port scan" if len(ports) >= min_ports else "host sweep" if len(hosts) >= min_hosts else "scan (TRW)"
            flagged[src] = {"ts": t0, "ts_end": w_items[-1][1].ts_start if w_items else t0, "ports": len(ports), "hosts": len(hosts), "flows": len(w_items),
                            "failed_ratio": ratio, "kind": kind, "uids": [u for u in (ctx.flow_uids.get(i) for i, _ in w_items[:50]) if u],
                            "trw": {"distinct_destinations": n_dst, "failures_to_decision": failures}, "zeek_notices": []}

        # Zeek's own verdicts corroborate or add
        if ctx.zeek is not None:
            for n in ctx.zeek.scan_notices():
                src = str(n.get("src") or n.get("id.orig_h") or "")
                if not src:
                    continue
                note = str(n.get("note"))
                if src in flagged:
                    flagged[src]["zeek_notices"].append(note)
                    continue
                ts = datetime.fromtimestamp(float(n["ts"]), tz=timezone.utc) if n.get("ts") else (ctx.flows[0].ts_start if ctx.flows else None)
                if ts is None:
                    continue
                flagged[src] = {"ts": ts, "ts_end": ts, "ports": 0, "hosts": 0, "flows": 0, "failed_ratio": None,
                                "kind": "port scan" if note == "Scan::Port_Scan" else "host sweep", "uids": [n["uid"]] if n.get("uid") else [],
                                "trw": None, "zeek_notices": [note], "zeek_msg": str(n.get("msg", ""))[:200]}

        for src, d in sorted(flagged.items(), key=lambda kv: (kv[1]["ts"], kv[0])):
            trw = d["trw"]
            if trw is not None:
                conf = min(0.95, 0.6 + 0.35 * (d["failed_ratio"] or 0.0))
                desc = (f"{d['kind']} from {src}: {d['ports']} distinct ports, {d['hosts']} distinct hosts, {d['flows']} flows in window "
                        f"[{d['ts'].isoformat()} .. {d['ts_end'].isoformat()}], failed_ratio={d['failed_ratio']:.2f}, "
                        f"method=TRW(theta0={self.theta0},theta1={self.theta1},alpha={self.alpha},beta={self.beta}) "
                        f"decided after {trw['distinct_destinations']} destinations ({trw['failures_to_decision']} failed)")
            else:
                conf = 0.8
                desc = f"{d['kind']} from {src} reported by Zeek {d['zeek_notices'][0]}: {d.get('zeek_msg', '')}"
            if trw is not None and d["zeek_notices"]:
                conf = min(0.98, conf + 0.1)
                desc += f"; corroborated by Zeek {','.join(sorted(set(d['zeek_notices'])))}"
            ctx.add(ForensicFindingV1(seq=1, ts=d["ts"], src_ip=src, technique_id="T1046", rule_id="scan_detection.v1", confidence=round(conf, 3),
                                      evidence_sha256=ctx.source_sha256, description=desc),
                    uids=d["uids"], context={"kind": d["kind"], "zeek_notices": d["zeek_notices"], "trw": trw})
        ctx.stats["scan_sources"] = len(flagged)
        ctx.algorithms["scan_detection"] = "trw_jung2004+zeek_scan_policy_v3"
