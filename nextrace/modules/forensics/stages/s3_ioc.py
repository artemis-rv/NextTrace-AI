"""Stage 3 — IOC matching against the MISP-synchronised snapshot.

Local matching only (no network at analysis time):
  * IPs: hash-set exact match, then CIDR membership (both directions of every flow),
  * domains: names observed by Zeek (TLS SNI, HTTP Host, DNS answers) or caller-supplied
    ``params["dns_metadata"]`` ({ip: name}); flow records themselves never carry names,
  * file hashes: Zeek ``files.log`` md5/sha1/sha256 (``hash-all-files``).

Snapshot resolution order: ``params["ioc_snapshot"]`` (inline dict, tests/ad-hoc) →
``params["ioc_snapshot_sha256"]`` (content-addressed object, IR-002) → the local MISP cache file.
Each finding carries the matched indicator and its MISP context for stage 7.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Callable

from nextrace.contracts.forensics import ForensicFindingV1
from nextrace.modules.forensics.context import ForensicContext
from nextrace.modules.forensics.misp import IocContext, IocSnapshot, read_snapshot
from nextrace.storage.object_store import LocalObjectStore, ObjectRef

log = logging.getLogger(__name__)

ObjectResolver = Callable[[str], ObjectRef | None]


def _describe(ctx_: IocContext) -> str:
    bits = []
    if ctx_.event_id:
        bits.append(f"misp_event={ctx_.event_id}")
    if ctx_.threat_level_id:
        bits.append(f"threat_level={ctx_.threat_level_id}")
    if ctx_.tags:
        bits.append("tags=" + ",".join(ctx_.tags[:6]))
    if ctx_.sightings:
        bits.append(f"sightings={ctx_.sightings}")
    if ctx_.event_info:
        bits.append(f"event='{ctx_.event_info[:80]}'")
    return " ".join(bits)


class IocMatchingStage:
    name = "ioc_match"
    critical = False

    def __init__(self, store: LocalObjectStore | None = None, resolve_object: ObjectResolver | None = None,
                 cache_path: Any = None, max_age_s: int = 2 * 86400):
        self.store = store
        self.resolve_object = resolve_object
        self.cache_path = cache_path
        self.max_age_s = max_age_s

    def applies(self, ctx: ForensicContext) -> bool:
        return ctx.wants("ioc_match")

    # -- snapshot resolution ------------------------------------------------------------------
    def load(self, ctx: ForensicContext) -> IocSnapshot | None:
        inline = ctx.params.get("ioc_snapshot")
        if isinstance(inline, dict):
            return IocSnapshot.from_dict(inline, source="inline")
        sha = ctx.params.get("ioc_snapshot_sha256")
        if isinstance(sha, str) and self.store is not None and self.resolve_object is not None:
            ref = self.resolve_object(sha)
            if ref is None or not self.store.verify(ref):
                ctx.limit("ioc_match: referenced IOC snapshot object missing or failed integrity verification")
                return None
            with self.store.open(ref) as fh:
                return IocSnapshot.from_dict(json.loads(fh.read().decode()), source=f"object:{sha[:12]}")
        if self.cache_path is not None:
            return read_snapshot(self.cache_path)
        return None

    # -- matching -----------------------------------------------------------------------------
    def run(self, ctx: ForensicContext) -> None:
        snap = self.load(ctx)
        if snap is None or snap.empty:
            ctx.limit("ioc_match analysis: no valid IOC snapshot available (inline, object store, or MISP cache)")
            ctx.algorithms["ioc_match"] = "unavailable"
            return
        ctx.ioc = snap
        if snap.age_s() > self.max_age_s:
            ctx.limit(f"ioc_match: snapshot {snap.version} is {int(snap.age_s() // 3600)}h old (stale beyond {self.max_age_s // 3600}h)")
        ctx.stats["ioc_snapshot"] = {"version": snap.version, "source": snap.source, "indicators": snap.size(), "generated_at": snap.generated_at.isoformat()}

        seen: set[tuple[str, str]] = set()
        n_ip = n_dom = n_hash = 0
        for i, f in enumerate(ctx.flows):
            for role, ip in (("dst", str(f.dst_ip)), ("src", str(f.src_ip))):
                hit = snap.ip_match(ip)
                if not hit or (hit, ip) in seen:
                    continue
                seen.add((hit, ip))
                n_ip += 1
                c = snap.ctx(hit)
                exact = hit == ip
                ctx.add(ForensicFindingV1(
                    seq=1, ts=f.ts_start, src_ip=str(f.src_ip), dst_ip=str(f.dst_ip), technique_id="T1071" if role == "dst" else None,
                    rule_id="ioc_match.v1", confidence=0.9 if exact else 0.75, evidence_sha256=ctx.source_sha256,
                    description=(f"IOC match ({role} IP {ip} {'==' if exact else 'in'} {hit}) in flow {f.src_ip}:{f.src_port} -> {f.dst_ip}:{f.dst_port}/{f.proto} "
                                 f"[snapshot={snap.version}] {_describe(c)}").strip()),
                    uids=ctx.uids_for_flow(i), indicators=[hit], context={"misp": c.as_dict(), "role": role, "match": "exact" if exact else "cidr"})

        # domains: Zeek-observed names first, caller-supplied metadata second
        names: dict[str, set[str]] = {ip: set(v) for ip, v in ctx.names.items()}
        meta = ctx.params.get("dns_metadata")
        if isinstance(meta, dict):
            for ip, name in meta.items():
                if name:
                    names.setdefault(str(ip), set()).add(str(name).strip().lower().rstrip("."))
        if snap.domains and not names:
            ctx.limit("ioc_match: domain IOC matching not performed (no Zeek dns/ssl/http names and no params.dns_metadata)")
        if snap.domains and names:
            first_flow: dict[str, tuple[int, Any]] = {}
            for i, f in enumerate(ctx.flows):
                first_flow.setdefault(str(f.dst_ip), (i, f))
                first_flow.setdefault(str(f.src_ip), (i, f))
            for ip, observed in sorted(names.items()):
                for dom in sorted(observed):
                    hit = dom if dom in snap.domains else next((d for d in snap.domains if dom.endswith("." + d)), None)
                    if not hit or (hit, ip) in seen:
                        continue
                    seen.add((hit, ip))
                    n_dom += 1
                    c = snap.ctx(hit)
                    idx, f = first_flow.get(ip, (None, None))
                    ts = f.ts_start if f else (ctx.flows[0].ts_start if ctx.flows else datetime.now(timezone.utc))
                    ctx.add(ForensicFindingV1(
                        seq=1, ts=ts, src_ip=str(f.src_ip) if f else None, dst_ip=str(f.dst_ip) if f else None, technique_id="T1071",
                        rule_id="ioc_match.v1", confidence=0.85, evidence_sha256=ctx.source_sha256,
                        description=f"IOC domain match ({dom} ~ {hit}) observed for {ip} via Zeek/DNS metadata [snapshot={snap.version}] {_describe(c)}".strip()),
                        uids=ctx.uids_for_flow(idx) if idx is not None else [], indicators=[hit], context={"misp": c.as_dict(), "match": "domain", "ip": ip})

        # file hashes from Zeek files.log
        for h, meta_h in ctx.hashes.items():
            if h in snap.hashes and (h, "hash") not in seen:
                seen.add((h, "hash"))
                n_hash += 1
                c = snap.ctx(h)
                ts = datetime.fromtimestamp(float(meta_h["ts"]), tz=timezone.utc) if meta_h.get("ts") else (ctx.flows[0].ts_start if ctx.flows else datetime.now(timezone.utc))
                tx = (meta_h.get("tx_hosts") or [None])[0] if isinstance(meta_h.get("tx_hosts"), list) else meta_h.get("tx_hosts")
                rx = (meta_h.get("rx_hosts") or [None])[0] if isinstance(meta_h.get("rx_hosts"), list) else meta_h.get("rx_hosts")
                ctx.add(ForensicFindingV1(
                    seq=1, ts=ts, src_ip=tx, dst_ip=rx, technique_id="T1105", rule_id="ioc_match.v1", confidence=0.95, evidence_sha256=ctx.source_sha256,
                    description=f"IOC file-hash match ({h}) mime={meta_h.get('mime_type')} name={meta_h.get('filename')} [snapshot={snap.version}] {_describe(c)}".strip()),
                    uids=[meta_h["uid"]] if meta_h.get("uid") else [], indicators=[h], context={"misp": c.as_dict(), "match": "hash"})

        ctx.stats["ioc_matches"] = {"ip": n_ip, "domain": n_dom, "hash": n_hash}
        ctx.algorithms["ioc_match"] = "hash_set+cidr+zeek_names+file_hashes_v3"
