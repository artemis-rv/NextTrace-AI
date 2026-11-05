"""Stage 7 — Hypothesis validation when evidence is missing or incomplete.

Problem: detections (stages 3-5) and correlations (stage 6) only describe what *was* observed. A DFIR
case also needs the steps nobody saw: how a beaconing host was first accessed, whether a scanner is a
compromised host or an authorised tool, whether a remote session to another host was lateral movement.
Liu, Singhal & Wijesekera (IFIP 2015, the paper this stage follows) answer this with **abductive
reasoning** over attack-step rules plus an **anti-forensics database** that explains missing evidence;
their follow-up (IFIP 2016) scores hypotheses with **Bayes' theorem** using P(E|H) and P(E|not H) from
expert knowledge, but explicitly does not estimate false negatives, i.e. it does not price *missing*
evidence. This stage implements both and adds that missing piece:

1. Facts. Findings and flows become typed facts (``scan``, ``beacon``, ``ioc_contact``, ``ioc_domain``,
   ``ioc_file``, ``inbound_from_ioc``, ``remote_service_conn``, ``inbound_external_session``,
   ``large_upload``), each with a stable evidence id, time, confidence and Zeek UIDs.
2. Abduction. Observed facts instantiate the hypotheses they would be evidence of; every suspicious
   host also gets the *causes* that must exist but were not observed (initial access, a C2 channel).
   Analysts can pose their own hypotheses through ``params.hypotheses``.
3. Evaluation (likelihood ratios, log domain). For each predicted observable:
     present with confidence c  -> LR = (p / f) ** (2c - 1)      (reliability-tempered; c = 0.5 is neutral)
     absent with visibility v   -> LR = (1 - v p) / (1 - v f)
   where p = P(obs | H), f = P(obs | not H). f already contains the detector's false-positive rate, so the
   finding's confidence only scales how much of p/f is credited; treating it as an independent
   probability that the evidence is real (Pearl virtual evidence) would count detector error twice and
   cap every finding near c/(1-c). Visibility v in [0, 1] is the chance the sensor would have
   recorded the evidence had H been true (detector ran, host on segment, capture window, budget,
   intelligence and Zeek coverage). v = 0 makes absence neutral ("absence of evidence"); v = 1 makes
   it count against H ("evidence of absence"). Every v < 1 names the gap and the next collection step.
   Time order is a hard acceptability check, as the paper's ``timeOrder``: out-of-order evidence does
   not support the hypothesis and is reported.
4. Propagation. P(host compromised) is a noisy-OR of its evidence-anchored hypotheses (and of lateral
   movement into it). Consequence/cause hypotheses (initial access, lateral movement, exfiltration, abduced
   C2) take a prior conditioned on that probability, iterated for up to ``max_rounds`` lateral hops.
5. Output. One ``hypothesis.v1`` finding per hypothesis (confidence = posterior) with the ENFSI verbal
   scale of its LR, its verdict, supporting, missing and out-of-order evidence, alternatives to exclude and
   next steps; supporting findings are tagged for stage 8; an evidence-graph JSON artifact (paper's
   Definition 2) records hosts, evidence, hypotheses and their links.
"""
from __future__ import annotations

import json
import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from typing import Any

from nextrace.contracts.forensics import ForensicFindingV1
from nextrace.modules.forensics.context import FindingEntry, ForensicContext
from nextrace.modules.forensics.hypothesis_kb import GAPS, HYPOTHESES, REMOTE_SERVICE_PORTS, HypothesisType, Observable, verbal_lr
from nextrace.storage.object_store import LocalObjectStore

FAILED_STATES = frozenset({"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"})
SUSPICIOUS_KINDS = ("scan", "beacon", "ioc_contact", "ioc_domain", "ioc_file")
CONDITIONED_TYPES = frozenset({"initial_access", "lateral_movement", "exfiltration"})
DEFAULT_INTERNAL_NETS = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,fc00::/7,fe80::/10"


@dataclass
class Fact:
    eid: str
    kind: str
    host: str
    peer: str | None
    ts: datetime
    confidence: float
    entry: FindingEntry | None = None
    uids: list[str] = field(default_factory=list)
    ts_last: datetime | None = None
    detail: str = ""


@dataclass
class Hypothesis:
    hid: str
    htype: HypothesisType
    host: str
    peer: str | None
    origin: str  # anchored | abduced_cause | analyst
    prior: float = 0.0
    log_lr: float = 0.0
    posterior: float = 0.0
    verdict: str = "inconclusive"
    mean_visibility: float = 0.0
    supporting: list[dict[str, Any]] = field(default_factory=list)
    absent: list[dict[str, Any]] = field(default_factory=list)
    violations: list[dict[str, Any]] = field(default_factory=list)
    support_facts: list[Fact] = field(default_factory=list)
    explains: list[str] = field(default_factory=list)
    explained_by: list[str] = field(default_factory=list)
    technique: str = ""

    @property
    def conditioned(self) -> bool:
        return self.htype.name in CONDITIONED_TYPES or self.origin == "abduced_cause"

    @property
    def lr(self) -> float:
        return math.exp(max(-700.0, min(700.0, self.log_lr)))

    def statement(self) -> str:
        peer = self.peer or ("an unobserved external source" if self.htype.name == "initial_access" else "an unobserved peer")
        return self.htype.statement.format(host=self.host, peer=peer)


@dataclass
class _Env:
    visible: set[str]
    t_first: datetime | None
    t_last: datetime | None
    duration: float
    fraction: float
    detectors: set[str]
    snapshot: bool
    snapshot_domains: bool
    names: bool
    hashes: bool
    first_susp: dict[str, datetime]
    known_scanners: set[str]


def noisy_or(ps: list[float]) -> float:
    out = 1.0
    for p in ps:
        out *= 1.0 - max(0.0, min(1.0, p))
    return 1.0 - out


def _gap(gap_id: str, **kw: Any) -> dict[str, str]:
    reason, step = GAPS[gap_id]
    return {"gap": gap_id, "reason": reason.format(**kw), "next_step": step.format(**kw)}


class HypothesisValidationStage:
    name = "hypothesis_validation"
    critical = False

    def __init__(self, store: LocalObjectStore | None = None, internal_nets: str = DEFAULT_INTERNAL_NETS, supported: float = 0.8, plausible: float = 0.5,
                 refuted: float = 0.05, lookback_s: float = 3600.0, beacon_period_s: float = 60.0, beacon_min_flows: int = 10,
                 upload_bytes: int = 10_000_000, upload_ratio: float = 5.0, tolerance_s: float = 300.0, max_hypotheses: int = 200, max_rounds: int = 3):
        self.store = store
        self.nets = [ip_network(n.strip(), strict=False) for n in internal_nets.split(",") if n.strip()]
        self.supported, self.plausible, self.refuted = supported, plausible, refuted
        self.lookback_s, self.beacon_period_s, self.beacon_min_flows = lookback_s, beacon_period_s, beacon_min_flows
        self.upload_bytes, self.upload_ratio, self.tolerance_s = upload_bytes, upload_ratio, tolerance_s
        self.max_hypotheses, self.max_rounds = max_hypotheses, max_rounds

    def applies(self, ctx: ForensicContext) -> bool:
        return bool(ctx.param("hypothesis_validation", True)) and bool(ctx.findings or ctx.params.get("hypotheses"))

    def internal(self, ip: str | None) -> bool:
        if not ip:
            return False
        try:
            a = ip_address(ip)
        except ValueError:
            return False
        return any(a.version == n.version and a in n for n in self.nets)

    # ------------------------------------------------------------------------------------- run
    def run(self, ctx: ForensicContext) -> None:
        facts = self._facts(ctx)
        env = self._env(ctx, facts)
        idx: dict[tuple[str, str], list[Fact]] = defaultdict(list)
        for f in facts:
            idx[(f.kind, f.host)].append(f)
        hyps = self._generate(ctx, facts, env)
        comp = self._evaluate_all(hyps, idx, env)
        self._link(hyps)
        self._emit(ctx, hyps, facts, env, comp)

    # ----------------------------------------------------------------------------------- facts
    def _facts(self, ctx: ForensicContext) -> list[Fact]:
        out: list[Fact] = []
        n = 0
        for e in ctx.findings:
            f, rule = e.finding, e.rule
            src, dst = (str(f.src_ip) if f.src_ip else None), (str(f.dst_ip) if f.dst_ip else None)
            items: list[tuple[str, str | None, str | None]] = []
            if rule == "scan_detection" and src:
                items = [("scan", src, None)]
            elif rule == "beacon_detection" and src:
                items = [("beacon", src, dst)]
            elif rule == "ioc_match":
                m = e.context.get("match")
                if m in ("exact", "cidr") and src and dst:
                    items = [("ioc_contact", src, dst)] if e.context.get("role") == "dst" else [("ioc_contact", dst, src), ("inbound_from_ioc", dst, src)]
                elif m == "domain" and src and dst:
                    ioc_ip = e.context.get("ip")
                    host, peer = (src, dst) if ioc_ip == dst else (dst, src)
                    items = [("ioc_domain", host, peer)]
                elif m == "hash" and dst:
                    items = [("ioc_file", dst, src)]
            if not items:
                continue
            n += 1
            eid = e.context.setdefault("eid", f"E{n}")
            conf = f.confidence if f.confidence is not None else 0.75
            for kind, host, peer in items:
                if host:
                    out.append(Fact(eid, kind, host, peer, f.ts, conf, e, list(e.uids[:10]), detail=f"{f.rule_id}: {f.description[:160]}"))

        # flow facts, aggregated per (host, peer)
        agg: dict[tuple[str, str, str], dict[str, Any]] = {}
        for i, f in enumerate(ctx.flows):
            s, d = str(f.src_ip), str(f.dst_ip)
            ok = (f.resp_pkts or 0) > 0 and f.conn_state not in FAILED_STATES
            si, di = self.internal(s), self.internal(d)
            if si and di and ok and f.dst_port in REMOTE_SERVICE_PORTS:
                key = ("remote_service_conn", s, d)
            elif not si and di and ok:
                key = ("inbound_external_session", d, s)
            elif si and not di:
                key = ("large_upload", s, d)
            else:
                continue
            a = agg.setdefault(key, {"ts": f.ts_start, "ts_last": f.ts_start, "n": 0, "orig": 0, "resp": 0, "ports": set(), "uids": []})
            a["ts"], a["ts_last"] = min(a["ts"], f.ts_start), max(a["ts_last"], f.ts_start)
            a["n"] += 1
            a["orig"] += f.orig_bytes
            a["resp"] += f.resp_bytes
            a["ports"].add(f.dst_port)
            if i in ctx.flow_uids and len(a["uids"]) < 10:
                a["uids"].append(ctx.flow_uids[i])
        m = 0
        for (kind, host, peer), a in sorted(agg.items(), key=lambda kv: (kv[1]["ts"], kv[0])):
            if kind == "large_upload" and not (a["orig"] >= self.upload_bytes and a["orig"] >= self.upload_ratio * max(1, a["resp"])):
                continue
            m += 1
            ports = ",".join(str(p) for p in sorted(p for p in a["ports"] if p is not None))
            detail = f"{a['n']} flow(s) {host if kind != 'inbound_external_session' else peer} -> {peer if kind != 'inbound_external_session' else host} ports {ports}"
            if kind == "large_upload":
                detail += f", {a['orig']} bytes out / {a['resp']} in"
            out.append(Fact(f"F{m}", kind, host, peer, a["ts"], 1.0, None, a["uids"], a["ts_last"], detail))
        return out

    def _env(self, ctx: ForensicContext, facts: list[Fact]) -> _Env:
        visible: set[str] = set()
        t_first = t_last = None
        for f in ctx.flows:
            visible.add(str(f.src_ip))
            visible.add(str(f.dst_ip))
            end = f.ts_end or f.ts_start
            t_first = f.ts_start if t_first is None or f.ts_start < t_first else t_first
            t_last = end if t_last is None or end > t_last else t_last
        src_pk, done = ctx.stats.get("source_packets") or 0, ctx.stats.get("packets") or 0
        fraction = min(1.0, done / src_pk) if ctx.stats.get("truncated_at_budget") and src_pk else 1.0
        first: dict[str, datetime] = {}
        for f in facts:
            if f.kind in SUSPICIOUS_KINDS and (f.host not in first or f.ts < first[f.host]):
                first[f.host] = f.ts
        ioc = ctx.ioc
        return _Env(visible=visible, t_first=t_first, t_last=t_last, duration=(t_last - t_first).total_seconds() if t_first and t_last else 0.0,
                    fraction=fraction, detectors=set(ctx.algorithms), snapshot=bool(ioc and not ioc.empty), snapshot_domains=bool(ioc and ioc.domains),
                    names=bool(ctx.names or ctx.params.get("dns_metadata")), hashes=bool(ctx.hashes), first_susp=first,
                    known_scanners={str(x) for x in (ctx.params.get("known_scanners") or [])})

    # ------------------------------------------------------------------------------- abduction
    def _generate(self, ctx: ForensicContext, facts: list[Fact], env: _Env) -> list[Hypothesis]:
        found: dict[tuple[str, str, str | None], Hypothesis] = {}

        def add(t: str, host: str, peer: str | None, origin: str) -> None:
            key = (t, host, peer)
            if key in found:
                if origin == "analyst":
                    found[key].origin = "analyst"
                return
            found[key] = Hypothesis(f"H{len(found) + 1}", HYPOTHESES[t], host, peer, origin)

        for item in ctx.params.get("hypotheses") or []:  # analyst hypotheses first
            if not isinstance(item, dict) or item.get("type") not in HYPOTHESES or not item.get("host"):
                ctx.limit(f"hypothesis_validation: ignored malformed analyst hypothesis {str(item)[:80]}")
                continue
            try:
                host = str(ip_address(str(item["host"])))
                peer = str(ip_address(str(item["peer"]))) if item.get("peer") else None
            except ValueError:
                ctx.limit(f"hypothesis_validation: ignored analyst hypothesis with invalid address {str(item)[:80]}")
                continue
            add(item["type"], host, peer, "analyst")

        suspicious: set[str] = set()
        c2_peers: set[tuple[str, str | None]] = set()
        for f in sorted(facts, key=lambda x: (x.ts, x.eid, x.kind)):
            if not self.internal(f.host):
                continue
            if f.kind in ("beacon", "ioc_contact", "ioc_domain", "ioc_file"):
                peer = f.peer if f.peer and not self.internal(f.peer) else None
                add("c2_channel", f.host, peer, "anchored")
                c2_peers.add((f.host, peer))
            elif f.kind == "scan":
                add("internal_recon", f.host, None, "anchored")
            elif f.kind == "inbound_from_ioc":
                add("initial_access", f.host, f.peer, "anchored")
            if f.kind in SUSPICIOUS_KINDS or f.kind == "inbound_from_ioc":
                suspicious.add(f.host)
        for f in facts:
            if f.kind == "remote_service_conn" and (f.host in suspicious or (f.peer in suspicious)):
                add("lateral_movement", f.host, f.peer, "anchored")
            elif f.kind == "large_upload" and (f.host in suspicious or (f.host, f.peer) in c2_peers):
                add("exfiltration", f.host, f.peer, "anchored")
        for host in sorted(suspicious):  # abduced causes: what must have happened but was not observed
            if not any(k[0] == "initial_access" and k[1] == host for k in found):
                add("initial_access", host, None, "abduced_cause")
            if not any(k[0] == "c2_channel" and k[1] == host for k in found):
                add("c2_channel", host, None, "abduced_cause")
        hyps = list(found.values())
        if len(hyps) > self.max_hypotheses:
            ctx.limit(f"hypothesis_validation: {len(hyps)} hypotheses generated, evaluated the first {self.max_hypotheses}")
            hyps = hyps[: self.max_hypotheses]
        return hyps

    # ------------------------------------------------------------------------------ evaluation
    def _evaluate_all(self, hyps: list[Hypothesis], idx: dict[tuple[str, str], list[Fact]], env: _Env) -> dict[str, float]:
        tier_a = [h for h in hyps if not h.conditioned]
        tier_b = [h for h in hyps if h.conditioned]
        for h in tier_a:
            self._evaluate(h, idx, env, {})
        base: dict[str, list[float]] = defaultdict(list)
        for h in tier_a:
            base[h.host].append(h.posterior)
        comp_a = {host: noisy_or(ps) for host, ps in base.items()}
        comp = dict(comp_a)
        for _ in range(max(1, self.max_rounds)):
            for h in tier_b:
                self._evaluate(h, idx, env, comp)
            new = {host: [p] for host, p in comp_a.items()}
            for h in tier_b:
                if h.htype.name == "lateral_movement" and h.peer:
                    new.setdefault(h.peer, []).append(h.posterior)
            updated = {host: noisy_or(ps) for host, ps in new.items()}
            if all(abs(updated.get(k, 0) - comp.get(k, 0)) < 1e-4 for k in set(updated) | set(comp)):
                comp = updated
                break
            comp = updated
        return comp

    def _evaluate(self, h: Hypothesis, idx: dict[tuple[str, str], list[Fact]], env: _Env, comp: dict[str, float]) -> None:
        t = h.htype
        h.prior = t.base_prior + (t.compromised_prior - t.base_prior) * comp.get(h.host, 0.0) if h.conditioned else t.base_prior
        h.log_lr, h.supporting, h.absent, h.violations, h.support_facts = 0.0, [], [], [], []
        vis: list[float] = []
        for obs in t.observables:
            p, f = obs.p_h, obs.p_not_h
            if obs.name == "scan" and h.host in env.known_scanners:
                f = 0.95  # explained by the benign alternative (explicit negative knowledge, as the paper's -predicates)
            valid, late = self._observe(obs, h, idx, env)
            for v_ in late:
                h.violations.append({"observable": obs.name, "eid": v_.eid, "ts": v_.ts.isoformat(), "detail": v_.detail})
            if valid:
                c = max(0.5, min(1.0, max(x.confidence for x in valid)))
                lr = (p / f) ** (2.0 * c - 1.0)  # reliability-tempered: c=0.5 uninformative, c=1 full p/f (detector FPs already in f)
                h.supporting.append({"observable": obs.name, "eids": sorted({x.eid for x in valid}), "confidence": round(c, 3), "lr": round(lr, 3),
                                     "ts": min(x.ts for x in valid).isoformat(), "uids": sorted({u for x in valid for u in x.uids})[:10],
                                     "detail": valid[0].detail})
                h.support_facts.extend(valid)
                vis.append(1.0)
            else:
                v, gaps = self._visibility(obs, h, idx, env)
                lr = (1 - v * p) / (1 - v * f)
                h.absent.append({"observable": obs.name, "visibility": round(v, 3), "lr": round(lr, 3), "gaps": gaps, "why": obs.why})
                vis.append(v)
            h.log_lr += math.log(lr)
        prior_odds = h.prior / (1 - h.prior)
        odds = prior_odds * h.lr
        h.posterior = odds / (1 + odds) if math.isfinite(odds) else 1.0
        h.mean_visibility = sum(vis) / len(vis) if vis else 0.0
        if h.posterior >= self.supported:
            h.verdict = "supported"
        elif h.posterior >= self.plausible:
            h.verdict = "plausible"
        elif h.posterior <= self.refuted and h.mean_visibility >= 0.5:
            h.verdict = "refuted"
        else:
            h.verdict = "inconclusive"

    def _observe(self, obs: Observable, h: Hypothesis, idx: dict[tuple[str, str], list[Fact]], env: _Env) -> tuple[list[Fact], list[Fact]]:
        """Return (time-valid facts, facts present but out of order)."""
        tol = self.tolerance_s
        if obs.name == "peer_compromise_after":
            if not h.peer:
                return [], []
            conns = [f for f in idx.get(("remote_service_conn", h.host), []) if f.peer == h.peer]
            t0 = min((c.ts for c in conns), default=None)
            cands = [f for k in SUSPICIOUS_KINDS for f in idx.get((k, h.peer), [])]
            return [f for f in cands if t0 is None or f.ts >= t0], [f for f in cands if t0 is not None and f.ts < t0]
        cands = list(idx.get((obs.name, h.host), []))
        if h.peer and obs.name != "scan":
            cands = [f for f in cands if f.peer == h.peer]
        ts_h = env.first_susp.get(h.host)
        if ts_h is None:
            return cands, []
        if h.htype.name in ("lateral_movement", "exfiltration"):
            ok = [f for f in cands if (f.ts_last or f.ts).timestamp() >= ts_h.timestamp() - tol]
        elif h.htype.name == "initial_access":
            ok = [f for f in cands if f.ts.timestamp() <= ts_h.timestamp() + tol and (f.ts_last or f.ts).timestamp() >= ts_h.timestamp() - self.lookback_s]
        else:
            return cands, []
        return ok, [f for f in cands if f not in ok]

    def _visibility(self, obs: Observable, h: Hypothesis, idx: dict[tuple[str, str], list[Fact]], env: _Env) -> tuple[float, list[dict[str, str]]]:
        if obs.detector != "flows" and obs.detector not in env.detectors:
            return 0.0, [_gap("detector_not_run", detector=obs.detector, observable=obs.name)]
        subject = h.peer if obs.name == "peer_compromise_after" else h.host
        if not subject or subject not in env.visible:
            return 0.0, [_gap("host_not_visible", subject=subject or "the peer")]
        if obs.name == "remote_service_conn" and h.peer and h.peer not in env.visible:
            return 0.0, [_gap("host_not_visible", subject=h.peer)]
        if obs.name in ("ioc_contact", "ioc_domain", "ioc_file", "inbound_from_ioc") and not env.snapshot:
            return 0.0, [_gap("no_ioc_snapshot")]
        if obs.name == "ioc_domain":
            if not env.snapshot_domains:
                return 0.0, [_gap("no_domain_iocs")]
            if not env.names:
                return 0.0, [_gap("no_names")]
        if obs.name == "ioc_file" and not env.hashes:
            return 0.0, [_gap("no_file_hashes")]
        v, gaps = 1.0, []
        needed = self.beacon_min_flows * self.beacon_period_s
        if obs.name == "beacon" and env.duration < needed:
            v *= env.duration / needed
            gaps.append(_gap("short_capture", duration=env.duration, needed=needed, min_flows=self.beacon_min_flows, period=self.beacon_period_s))
        if obs.name in ("inbound_external_session", "inbound_from_ioc"):
            first = env.first_susp.get(h.host)
            if first is not None and env.t_first is not None:
                cov = max(0.0, min(1.0, (first - env.t_first).total_seconds() / self.lookback_s))
                if cov < 1.0:
                    v *= cov
                    start = datetime.fromtimestamp(first.timestamp() - self.lookback_s, tz=timezone.utc)
                    gaps.append(_gap("outside_window", coverage=cov, lookback=self.lookback_s, first=first.isoformat(), subject=h.host, start=start.isoformat()))
        if obs.name == "peer_compromise_after" and env.t_last is not None:
            conns = [f for f in idx.get(("remote_service_conn", h.host), []) if f.peer == h.peer]
            t0 = min((c.ts for c in conns), default=env.first_susp.get(h.host))
            if t0 is not None:
                remaining = max(0.0, (env.t_last - t0).total_seconds())
                cov = min(1.0, remaining / needed)
                if cov < 1.0:
                    v *= cov
                    gaps.append(_gap("late_in_capture", remaining=remaining, first=t0.isoformat(), subject=h.peer, last=env.t_last.isoformat()))
        if env.fraction < 1.0:
            v *= env.fraction
            gaps.append(_gap("truncated", fraction=env.fraction))
        return v, gaps

    # ---------------------------------------------------------------------------- explanation
    def _link(self, hyps: list[Hypothesis]) -> None:
        """Paper's ``with_hypothesis``: an asserted cause must explain observed post-conditions."""
        by_host: dict[str, list[Hypothesis]] = defaultdict(list)
        for h in hyps:
            by_host[h.host].append(h)
        for h in hyps:
            if h.htype.name == "initial_access":
                targets = [x for x in by_host[h.host] if x is not h and x.htype.name != "initial_access"]
            elif h.htype.name == "lateral_movement" and h.peer:
                targets = [x for x in by_host[h.peer] if x.htype.name != "lateral_movement"]
            else:
                continue
            for x in targets:
                h.explains.append(x.hid)
                x.explained_by.append(h.hid)

    # ---------------------------------------------------------------------------------- output
    def _emit(self, ctx: ForensicContext, hyps: list[Hypothesis], facts: list[Fact], env: _Env, comp: dict[str, float]) -> None:
        c2_ok = {(h.host, h.peer) for h in hyps if h.htype.name == "c2_channel" and h.posterior >= self.plausible}
        records: list[dict[str, Any]] = []
        for h in hyps:
            h.technique = ("T1041" if (h.host, h.peer) in c2_ok else "T1048") if h.htype.name == "exfiltration" else h.htype.technique
            steps = list(dict.fromkeys(g["next_step"] for a in h.absent for g in a["gaps"]))
            rec = {"id": h.hid, "type": h.htype.name, "technique": h.technique, "tactic": h.htype.tactic, "statement": h.statement(), "host": h.host,
                   "peer": h.peer, "origin": h.origin, "prior": round(h.prior, 4), "posterior": round(h.posterior, 4), "lr": float(f"{h.lr:.4g}"),
                   "log10_lr": round(h.log_lr / math.log(10), 3), "verbal": verbal_lr(h.lr), "verdict": h.verdict, "mean_visibility": round(h.mean_visibility, 3),
                   "supporting": h.supporting, "absent": h.absent, "time_order_violations": h.violations, "alternatives": list(h.htype.alternatives),
                   "explains": h.explains, "explained_by": h.explained_by, "next_steps": steps}
            records.append(rec)
            ts = min((f.ts for f in h.support_facts), default=None) or env.first_susp.get(h.host) or env.t_first or datetime.now(timezone.utc)
            sup = "; ".join(f"{s['observable']} ({','.join(s['eids'])}, LR {s['lr']})" for s in h.supporting) or "none"
            miss = "; ".join(f"{a['observable']} (visibility {a['visibility']:.2f}{': ' + a['gaps'][0]['reason'] if a['gaps'] else ''})" for a in h.absent) or "none"
            desc = (f"[{h.verdict}] {h.statement()}. Posterior {h.posterior:.2f} from prior {h.prior:.2f}; LR {h.lr:.3g}, {verbal_lr(h.lr)} ({h.origin}). "
                    f"Supported by: {sup}. Missing: {miss}."
                    + (f" Out of time order: {len(h.violations)} item(s)." if h.violations else "")
                    + (f" Next: {steps[0]}" if steps else "") + f" Alternatives to exclude: {h.htype.alternatives[0]}")
            ctx.add(ForensicFindingV1(seq=1, ts=ts, src_ip=h.host, dst_ip=h.peer, technique_id=h.technique, rule_id="hypothesis.v1",
                                      confidence=round(h.posterior, 3), evidence_sha256=ctx.source_sha256, description=desc[:2000]),
                    uids=sorted({u for f in h.support_facts for u in f.uids})[:20], context={"hypothesis": rec})
            for f in h.support_facts:
                if f.entry is not None:
                    sup_list = f.entry.context.setdefault("supports", [])
                    if not any(s["hid"] == h.hid for s in sup_list):
                        sup_list.append({"hid": h.hid, "verdict": h.verdict})

        ctx.stats["hypotheses"] = records
        ctx.stats["hypothesis_verdicts"] = dict(Counter(h.verdict for h in hyps))
        ctx.stats["host_compromise"] = {k: round(v, 4) for k, v in sorted(comp.items())}
        ctx.algorithms["hypothesis_validation"] = "abductive_rule_kb+bayes_lr_with_visibility_v1"
        ctx.limit("hypothesis validation: likelihoods and priors are expert defaults (RESEARCH REQUIRED); observables are treated as "
                  f"conditionally independent; compromise propagation is limited to {self.max_rounds} lateral hop(s)")
        if self.store is not None and hyps:
            graph = self._graph(hyps, facts, comp)
            ref = self.store.put_bytes(json.dumps(graph, sort_keys=True, separators=(",", ":"), default=str).encode(), "artifact")
            ctx.add_artifact(ref, "artifact", "application/json")

    def _graph(self, hyps: list[Hypothesis], facts: list[Fact], comp: dict[str, float]) -> dict[str, Any]:
        """Evidence graph (Liu et al. Definition 2) extended with hypothesis (derivation) nodes."""
        nodes: dict[str, dict[str, Any]] = {}
        edges: list[dict[str, str]] = []
        for f in facts:
            n = nodes.setdefault(f.eid, {"id": f.eid, "type": "evidence", "kinds": [], "ts": f.ts.isoformat(), "host": f.host, "peer": f.peer,
                                         "confidence": f.confidence, "uids": f.uids, "detail": f.detail,
                                         "rule_id": f.entry.finding.rule_id if f.entry else "flow"})
            if f.kind not in n["kinds"]:
                n["kinds"].append(f.kind)
        for h in hyps:
            for ip in filter(None, (h.host, h.peer)):
                nodes.setdefault(f"host:{ip}", {"id": f"host:{ip}", "type": "host", "ip": ip, "internal": self.internal(ip),
                                                "p_compromised": round(comp.get(ip, 0.0), 4)})
            nodes[h.hid] = {"id": h.hid, "type": "hypothesis", "hypothesis": h.htype.name, "technique": h.technique, "verdict": h.verdict,
                            "posterior": round(h.posterior, 4), "statement": h.statement()}
            edges.append({"from": h.hid, "to": f"host:{h.host}", "rel": "about"})
            for s in h.supporting:
                for eid in s["eids"]:
                    edges.append({"from": eid, "to": h.hid, "rel": "supports"})
            for a in h.absent:
                edges.append({"from": h.hid, "to": f"missing:{h.hid}:{a['observable']}", "rel": "predicts_missing"})
                nodes[f"missing:{h.hid}:{a['observable']}"] = {"id": f"missing:{h.hid}:{a['observable']}", "type": "missing_evidence",
                                                               "observable": a["observable"], "visibility": a["visibility"], "gaps": [g["gap"] for g in a["gaps"]]}
            for x in h.explains:
                edges.append({"from": h.hid, "to": x, "rel": "explains"})
        return {"format": "nextrace-evidence-graph/1", "nodes": sorted(nodes.values(), key=lambda n: n["id"]), "edges": edges}
