"""Stage 8 — Finding prioritisation with MISP context and hypothesis support.

score = base_weight(rule) × confidence × misp_factor + corroboration_bonus, clipped to [0, 1].

* base_weight: per rule family (IOC match > beacon > scan > timeline); RESEARCH REQUIRED.
* misp_factor: from the matched indicator's MISP context — threat level (1 high … 4 undefined),
  ``to_ids``, sightings and a few well-known tags (``tlp``, ``kill-chain``, ``misp-galaxy``) nudge it.
  Findings without MISP context use 1.0, so intelligence can only raise or lower relative order,
  never fabricate a verdict.
* corroboration_bonus: +0.05 per distinct timeline-correlation rule that linked the finding (max +0.15).
* hypothesis_bonus: +0.05 per supported/plausible stage-7 hypothesis the finding is evidence for (max +0.10).
  Hypothesis findings themselves score ``w(hypothesis) × posterior``, so refuted hypotheses sink.

Deduplication keeps one entry per (rule family, src_ip, dst_ip, technique, minute) with the highest score.
Output is a ranked table placed in the report summary (no contract change); findings are untouched.
"""
from __future__ import annotations

import math
from typing import Any

from nextrace.modules.forensics.context import FindingEntry, ForensicContext

DEFAULT_WEIGHTS: dict[str, float] = {"ioc_match": 1.0, "hypothesis": 0.9, "beacon_detection": 0.8, "scan_detection": 0.7, "timeline_correlation": 0.3,
                                     "timeline": 0.1}
THREAT_LEVEL_FACTOR = {1: 1.0, 2: 0.9, 3: 0.75, 4: 0.7}
TAG_FACTORS = (("tlp:red", 1.05), ("tlp:amber", 1.02), ("kill-chain:command-and-control", 1.05), ("misp-galaxy:mitre-attack-pattern", 1.03),
               ("osint", 0.95), ("type:osint", 0.95), ("adversary:", 1.03))


def misp_factor(entry: FindingEntry) -> tuple[float, list[str]]:
    m = entry.context.get("misp")
    if not isinstance(m, dict):
        return 1.0, []
    reasons: list[str] = []
    f = THREAT_LEVEL_FACTOR.get(m.get("threat_level_id") or 4, 0.7) if m.get("threat_level_id") else 0.85
    reasons.append(f"misp_threat_level={m.get('threat_level_id') or 'n/a'}")
    if m.get("to_ids") is False:
        f *= 0.8
        reasons.append("to_ids=false")
    s = int(m.get("sightings") or 0)
    if s:
        f *= 1.0 + min(0.15, 0.03 * math.log1p(s))
        reasons.append(f"sightings={s}")
    for t in m.get("tags") or []:
        tl = str(t).lower()
        for prefix, k in TAG_FACTORS:
            if tl.startswith(prefix):
                f *= k
                reasons.append(f"tag={t}")
                break
    return f, reasons


class PrioritizationStage:
    name = "prioritization"
    critical = False

    def __init__(self, weights: dict[str, float] | None = None, top_n: int = 100):
        self.weights = dict(DEFAULT_WEIGHTS, **(weights or {}))
        self.top_n = top_n

    def applies(self, ctx: ForensicContext) -> bool:
        return bool(ctx.findings)

    def run(self, ctx: ForensicContext) -> None:
        weights = dict(self.weights, **(ctx.params.get("priority_weights") or {}))
        ctx.finalize_sequence()  # ranks must reference final seq numbers
        best: dict[tuple[str, str, str, str, int], dict[str, Any]] = {}
        for e in ctx.findings:
            f = e.finding
            base = weights.get(e.rule, 0.1)
            conf = f.confidence if f.confidence is not None else 0.5
            mf, reasons = misp_factor(e)
            corro = sorted(set(e.context.get("corroborated_by", [])))
            hyp = sorted(s["hid"] for s in e.context.get("supports", []) if s.get("verdict") in ("supported", "plausible"))
            bonus = min(0.15, 0.05 * len(corro)) + min(0.10, 0.05 * len(hyp))
            score = round(max(0.0, min(1.0, base * conf * mf + bonus)), 4)
            key = (e.rule, str(f.src_ip) if f.src_ip else "_", str(f.dst_ip) if f.dst_ip else "_", f.technique_id or "_", int(f.ts.timestamp()) // 60)
            row = {"seq": f.seq, "rule_id": f.rule_id, "priority_score": score, "priority_rank": 0,
                   "reasons": [f"base={base}", f"confidence={conf}", f"misp_factor={mf:.3f}", *reasons, *(f"corroborated:{c}" for c in corro),
                               *(f"supports:{h}" for h in hyp)]}
            if key not in best or score > best[key]["priority_score"] or (score == best[key]["priority_score"] and f.seq < best[key]["seq"]):
                best[key] = row
        table = sorted(best.values(), key=lambda r: (-r["priority_score"], r["seq"]))
        for rank, r in enumerate(table, start=1):
            r["priority_rank"] = rank
        ctx.priority = table[: self.top_n]
        ctx.stats["prioritized"] = len(table)
        ctx.algorithms["prioritization"] = "weighted_confidence_x_misp_context+corroboration+hypothesis_support_v4"
