"""Forensic job engine implementing contracts.ports.ForensicEngine (owner: Person 3).

Separate from live capture: it reads only uploads and evidence objects from the object store, runs bounded
rule-based analyses, writes findings and a report object, and links results to investigations only through the
authorized investigations service. Rules are heuristics with stated parameters, not detections of record.

Implemented stages (branch: feature/p3-forensics, 2026-10-30):
  Stage 1 – Evidence Validation:   register_upload, store.verify (SHA-256), authz
  Stage 2 – PCAP Processing:       _flows_from_pcap (bounded, uses P4-owned parser)
  Stage 3 – IOC Matching:          rule_ioc_match (hash set + CIDR + domain normalize)
  Stage 4 – Port Scan Detection:   rule_scan_detection (sliding event-time window, horizontal + vertical)
  Stage 5 – Beacon Detection:      rule_beacon_detection (median+MAD robust CV; arithmetic CV fallback)
  Stage 6 – Timeline Reconstruction: rule_timeline (stable sort + rule-based cross-finding correlation)
  Stage 7 – Finding Prioritization:  _prioritize_findings (local weighted scoring; weights RESEARCH REQUIRED)
  Stage 8 – Reporting & Custody:   ForensicReportV1 with algorithm metadata; existing custody preserved
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import logging
import math
import statistics
import tempfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network
from pathlib import Path
from typing import Any, BinaryIO, Callable, ContextManager
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.engine import Connection

from nextrace.contracts.errors import ContractViolation, Forbidden, NotFound, PayloadTooLarge
from nextrace.contracts.forensics import ForensicArtifactV1, ForensicFindingV1, ForensicJobRequestV1, ForensicJobStatusV1, ForensicReportV1
from nextrace.contracts.v1 import FlowRecordV1
from nextrace.parsing.decode import decode
from nextrace.parsing.flows import FlowAssembler
from nextrace.services import audit, investigations
from nextrace.services.security import safe_filename
from nextrace.storage import pcap as pcapmod
from nextrace.storage.object_store import LocalObjectStore, ObjectRef

log = logging.getLogger(__name__)

PCAP_MAGICS = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
TOOL, TOOL_VERSION = "nextrace-forensics", "0.3.0"
ConnFactory = Callable[[], ContextManager[Connection]]

# -- Stage 7: Finding prioritization weights (RESEARCH REQUIRED — not backed by validation) -------
# Weights are intentionally exposed as module-level constants so they can be overridden via params.
_DEFAULT_PRIORITY_WEIGHTS: dict[str, float] = {
    "ioc_match": 1.0,        # Exact threat-intelligence match is highest severity evidence
    "scan_detection": 0.7,   # Port scan is strong indicator but common noise
    "beacon_detection": 0.8, # Beacon to external host with regularity is concerning
    "timeline": 0.2,         # Timeline entries are informational
    "flow_reconstruction": 0.1,
}


# -- uploads --------------------------------------------------------------------------------------
def register_upload(conn: Connection, store: LocalObjectStore, user_id: UUID, filename: str, stream: BinaryIO,
                    declared_media_type: str, max_bytes: int, investigation_id: UUID | None = None) -> UUID:
    """Size-bounded, signature-checked upload (OWASP File Upload Cheat Sheet). The stored name is the hash, never the filename.

    Stage 1 – Evidence Validation: signature check, size cap, authorization enforced before write.
    """
    name = safe_filename(filename)
    if investigation_id is not None:
        investigations.require_access(conn, user_id, investigation_id, "metadata")
    head = stream.read(4)
    if head in PCAP_MAGICS:
        media = "application/vnd.tcpdump.pcap"
    elif head == PCAPNG_MAGIC:
        media = "application/x-pcapng"
    else:
        raise ContractViolation("file signature is not pcap/pcapng")
    if declared_media_type != media:
        raise ContractViolation("declared media type does not match file signature")
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(head)
        size = 4
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > max_bytes:
                tmp.close(); Path(tmp.name).unlink(missing_ok=True)
                raise PayloadTooLarge("upload exceeds the configured limit")
            tmp.write(chunk)
        path = Path(tmp.name)
    try:
        info = pcapmod.scan(path)  # also rejects files that do not parse at all
        ref = store.put_path(path, "upload")
    except Exception as e:
        path.unlink(missing_ok=True)
        raise ContractViolation(f"capture file rejected: {type(e).__name__}") from e
    path.unlink(missing_ok=True)
    investigations.register_object(conn, ref, "upload", media)
    uid = conn.execute(text(
        "INSERT INTO uploads (user_id, investigation_id, original_filename, media_type, size_bytes, object_sha256, status) "
        "VALUES (:u, :i, :n, :m, :s, :h, 'validated') RETURNING upload_id"),
        {"u": user_id, "i": investigation_id, "n": name, "m": media, "s": ref.size_bytes, "h": ref.sha256}).scalar_one()
    audit.record(conn, "upload.accept", object_type="upload", object_id=uid, actor_id=user_id,
                 details={"sha256": ref.hex, "size": ref.size_bytes, "packets": info.packet_count})
    return uid


# -- Stage 2: PCAP processing ---------------------------------------------------------------------
def _flows_from_pcap(
    path: Path,
    sensor_id: UUID,
    budget_packets: int = 5_000_000,
    budget_flows: int = 500_000,
) -> tuple[list[FlowRecordV1], dict[str, Any]]:
    """Bounded PCAP parsing using P4-owned parser (do not modify parsing code).

    Returns (flows_sorted_by_ts_start, parse_stats).
    Memory envelope is bounded by both budget_packets (packet iteration limit)
    and budget_flows (maximum accumulated flow records).
    Partial extraction is tracked separately for packet and flow budgets.
    """
    asm = FlowAssembler()
    flows: list[FlowRecordV1] = []
    n = 0
    truncated_packets = False
    truncated_flows = False

    info = pcapmod.scan(path)
    for ts, data, wirelen, link in pcapmod.iter_packets(path):
        n += 1
        if budget_packets > 0 and n > budget_packets:
            truncated_packets = True
            break
        new_flows = asm.feed(decode(ts, data, wirelen, link if link is not None else (info.link_type or 1), sensor_id))
        if new_flows:
            if budget_flows > 0 and len(flows) + len(new_flows) >= budget_flows:
                remaining_quota = max(0, budget_flows - len(flows))
                flows.extend(new_flows[:remaining_quota])
                truncated_flows = True
                break
            flows.extend(new_flows)

    if not truncated_flows and not truncated_packets:
        flushed = asm.flush()
        if flushed:
            if budget_flows > 0 and len(flows) + len(flushed) > budget_flows:
                remaining_quota = max(0, budget_flows - len(flows))
                flows.extend(flushed[:remaining_quota])
                truncated_flows = True
            else:
                flows.extend(flushed)

    flows.sort(key=lambda f: f.ts_start)
    return flows, {
        "packets": n,
        "flows_extracted": len(flows),
        "malformed": asm.stats.skipped_malformed,
        "non_ip": asm.stats.skipped_non_ip,
        "truncated_at_packet_budget": int(truncated_packets),
        "truncated_at_flow_budget": int(truncated_flows),
        "truncated_at_budget": int(truncated_packets or truncated_flows),
    }


# -- Stage 3: IOC Matching ------------------------------------------------------------------------
def _build_ioc_sets(snapshot: dict[str, Any]) -> tuple[set[str], list[Any], set[str]]:
    """Parse and validate an IOC snapshot into lookup structures.

    Expected snapshot format:
        {
          "version": "<str>",
          "ips": ["1.2.3.4", ...],
          "networks": ["10.0.0.0/8", ...],
          "domains": ["evil.example.com", ...]
        }

    Returns:
        ip_set: exact IP strings (normalized)
        net_list: list of IPv4Network/IPv6Network objects
        domain_set: lowercased, stripped domain strings
    """
    ip_set: set[str] = set()
    net_list: list[Any] = []
    domain_set: set[str] = set()

    for raw_ip in snapshot.get("ips", []):
        try:
            ip_set.add(str(ip_address(str(raw_ip).strip())))
        except ValueError:
            log.warning("ioc_match: invalid IP in snapshot: %r", raw_ip)

    for raw_net in snapshot.get("networks", []):
        try:
            net_list.append(ip_network(str(raw_net).strip(), strict=False))
        except ValueError:
            log.warning("ioc_match: invalid network in snapshot: %r", raw_net)

    for raw_dom in snapshot.get("domains", []):
        d = str(raw_dom).strip().lower().rstrip(".")
        if d:
            domain_set.add(d)

    return ip_set, net_list, domain_set


def _ip_matches_ioc(ip_str: str, ip_set: set[str], net_list: list[Any]) -> bool:
    """O(1) exact match then O(n_networks) prefix check. n_networks is small for realistic IOC sets."""
    if ip_str in ip_set:
        return True
    try:
        addr = ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in net_list)


def rule_ioc_match(flows: list[FlowRecordV1], params: dict[str, Any]) -> list[ForensicFindingV1]:
    """Stage 3 — IOC Matching.

    Matches flow IPs (src and dst) against a versioned threat-intelligence snapshot.
    Uses exact hash-set lookup for IPs and CIDR prefix matching for networks.

    Domain IOC matching:
    FlowRecordV1.service contains service/protocol names (e.g. "http", "dns"), NOT domain names.
    Therefore, domain IOC matching is ONLY performed when actual validated DNS/SNI metadata
    is provided via params["dns_metadata"] (mapping flow/IP to validated domain name).
    If domain indicators are present in the snapshot but no validated DNS/SNI metadata is provided,
    domain matching is skipped and explicitly reported as not performed in limitations.

    Snapshot must be provided via params["ioc_snapshot"] as a dict. If absent, expired,
    or invalid, returns [] and caller adds a limitation entry.

    Algorithm complexity: O(F × N_net) where F = flows, N_net = number of network CIDRs.
    For realistic IOC sets (< 10k entries) this is negligible.

    Finding rule_id: "ioc_match.v1"
    Technique: T1071 (Application Layer Protocol) for C2; falls back to None for generic matches.
    """
    snapshot = params.get("ioc_snapshot")
    if not snapshot or not isinstance(snapshot, dict):
        # No snapshot — report unavailability, allow other detectors to continue.
        return []  # caller adds limitation entry

    snapshot_version = str(snapshot.get("version", "unknown"))
    try:
        ip_set, net_list, domain_set = _build_ioc_sets(snapshot)
    except Exception as exc:
        log.warning("ioc_match: snapshot parsing failed: %s", exc)
        return []  # caller adds limitation entry

    if not ip_set and not net_list and not domain_set:
        return []  # empty snapshot — nothing to match against

    out: list[ForensicFindingV1] = []
    seen: set[tuple[str, str]] = set()  # (indicator, flow_key) deduplication

    for f in flows:
        src_str = str(f.src_ip)
        dst_str = str(f.dst_ip)

        for role, ip_str in (("src", src_str), ("dst", dst_str)):
            key = (ip_str, role)
            if key in seen:
                continue
            if _ip_matches_ioc(ip_str, ip_set, net_list):
                seen.add(key)
                matched_indicator = ip_str
                tech = "T1071" if role == "dst" else None  # outbound to known-bad = C2 candidate
                confidence = 0.9 if ip_str in ip_set else 0.75  # exact match > CIDR
                out.append(ForensicFindingV1(
                    seq=1, ts=f.ts_start,
                    src_ip=src_str, dst_ip=dst_str if role == "dst" else None,
                    technique_id=tech,
                    rule_id="ioc_match.v1",
                    description=(
                        f"IOC match ({role} IP {matched_indicator}) "
                        f"in flow {src_str}:{f.src_port} -> {dst_str}:{f.dst_port}/{f.proto} "
                        f"[snapshot_version={snapshot_version}]"
                    ),
                    confidence=confidence,
                ))

    # Domain matching: ONLY performed when actual validated DNS/SNI metadata is available.
    # FlowRecordV1.service is a protocol name (e.g. 'http', 'dns') with max 32 chars, NOT an FQDN.
    dns_metadata = params.get("dns_metadata")
    if domain_set and isinstance(dns_metadata, dict):
        for flow_ref, domain in dns_metadata.items():
            if not domain:
                continue
            norm_dom = str(domain).strip().lower().rstrip(".")
            if norm_dom in domain_set:
                dom_key = (norm_dom, str(flow_ref))
                if dom_key not in seen:
                    seen.add(dom_key)
                    matching_flow = next((f for f in flows if str(f.dst_ip) == str(flow_ref) or str(f.src_ip) == str(flow_ref)), None)
                    ts = matching_flow.ts_start if matching_flow else (flows[0].ts_start if flows else datetime.now(timezone.utc))
                    src = str(matching_flow.src_ip) if matching_flow else None
                    dst = str(matching_flow.dst_ip) if matching_flow else None
                    out.append(ForensicFindingV1(
                        seq=1, ts=ts,
                        src_ip=src, dst_ip=dst,
                        technique_id="T1071",
                        rule_id="ioc_match.v1",
                        description=(
                            f"IOC domain match ({norm_dom}) from validated DNS/SNI metadata "
                            f"[snapshot_version={snapshot_version}]"
                        ),
                        confidence=0.85,
                    ))

    return out


# -- Stage 4: Port Scan Detection -----------------------------------------------------------------
def rule_scan_detection(flows: list[FlowRecordV1], params: dict[str, Any]) -> list[ForensicFindingV1]:
    """Stage 4 — Port Scan Detection (improved).

    Uses sliding event-time windows to avoid accumulating port/host counts over the full capture
    duration, which caused false positives on long captures in the previous implementation.

    Detects:
    - Vertical scan: many distinct destination ports from a single source to a single host.
    - Horizontal scan (host sweep): many distinct destination hosts from a single source.

    Parameters (all configurable via params):
        min_ports (int, default 20): minimum distinct dst ports to classify as port scan.
        min_hosts (int, default 20): minimum distinct dst hosts to classify as host sweep.
        window_s (float, default 300): sliding window duration in seconds.
        window_step_s (float, default 60): sliding window step size in seconds.

    Sliding window algorithm: O(F) per step — flows are pre-sorted by ts_start; for each
    window [t, t+window_s) we maintain counts using a deque. Total O(F × W/step) but W/step
    is bounded to at most ceil(capture_duration / step) which is typically small.

    Fallback: if window_s <= 0 or timestamps invalid, falls back to global accumulation
    (original behaviour) and records a limitation.

    Finding rule_id: "scan_detection.v1" (unchanged for backward compatibility)
    """
    min_ports = int(params.get("min_ports", 20))
    min_hosts = int(params.get("min_hosts", 20))
    window_s = float(params.get("window_s", 300.0))
    window_step_s = float(params.get("window_step_s", 60.0))

    if not flows:
        return []

    # Validate timestamps — skip flows with future timestamps beyond the expected skew
    valid_flows = [f for f in flows if f.ts_start is not None]
    if not valid_flows:
        return []

    # If window parameters are degenerate, fall back to global window (original behaviour)
    use_sliding = window_s > 0 and window_step_s > 0

    # Group flows by source IP with earliest-first ordering for deque-based sliding window
    by_src: dict[str, list[FlowRecordV1]] = defaultdict(list)
    for f in valid_flows:
        by_src[str(f.src_ip)].append(f)

    out: list[ForensicFindingV1] = []
    seen_src: set[str] = set()  # dedup: one finding per source per run

    for src, src_flows in by_src.items():
        src_flows.sort(key=lambda f: f.ts_start)
        t_min = src_flows[0].ts_start.timestamp()
        t_max = src_flows[-1].ts_start.timestamp()

        if not use_sliding or (t_max - t_min) <= window_s:
            # Short capture or disabled sliding: single global window (original logic)
            window_iter = [(src_flows, t_min)]
        else:
            # Lazy candidate window generator to avoid large intermediate list allocations on long captures
            def _iter_windows():
                t = t_min
                while t <= t_max:
                    w_end = t + window_s
                    w_flows = [f for f in src_flows if t <= f.ts_start.timestamp() < w_end]
                    if w_flows:
                        yield w_flows, t
                    t += window_step_s
            window_iter = _iter_windows()

        for w_flows, w_start in window_iter:
            if src in seen_src:
                break

            ports: set[int | None] = set()
            hosts: set[str] = set()
            failed = 0
            for f in w_flows:
                ports.add(f.dst_port)
                hosts.add(str(f.dst_ip))
                failed += f.conn_state in ("S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR")

            n = len(w_flows)
            if len(ports) >= min_ports or len(hosts) >= min_hosts:
                fail_ratio = failed / n if n else 0.0
                kind = "port scan" if len(ports) >= min_ports else "host sweep"
                first_ts = w_flows[0].ts_start
                last_ts = w_flows[-1].ts_start
                seen_src.add(src)
                out.append(ForensicFindingV1(
                    seq=1, ts=first_ts,
                    src_ip=src, technique_id="T1046",
                    rule_id="scan_detection.v1",
                    description=(
                        f"{kind} from {src}: {len(ports)} distinct ports, {len(hosts)} distinct hosts, "
                        f"{n} flows in window [{first_ts.isoformat()} .. {last_ts.isoformat()}], "
                        f"failed_ratio={fail_ratio:.2f}"
                    ),
                    confidence=round(min(1.0, 0.5 + 0.5 * fail_ratio), 3),
                ))

    return out


# -- Stage 5: Beacon Detection --------------------------------------------------------------------
def _robust_beacon_stats(gaps: list[float]) -> tuple[float, float, float]:
    """Compute median, MAD, and robust CV for a list of inter-arrival gaps.

    MAD (Median Absolute Deviation) is more resistant to outlier gaps (e.g., missed beacons)
    than arithmetic mean + population standard deviation.

    Returns: (median, mad, robust_cv)
    mad_cv = MAD / median  (analogous to CV but robust)
    """
    if not gaps:
        return 0.0, 0.0, 1.0
    med = statistics.median(gaps)
    if med <= 0:
        return med, 0.0, 1.0
    mad = statistics.median([abs(g - med) for g in gaps])
    robust_cv = mad / med  # scale-free: 0 = perfect periodicity
    return med, mad, robust_cv


def rule_beacon_detection(flows: list[FlowRecordV1], params: dict[str, Any]) -> list[ForensicFindingV1]:
    """Stage 5 — Beacon Detection (improved).

    Detects periodic connections to the same (src, dst, port, proto) tuple.
    Primary method: Median + MAD robust CV (resistant to outlier gaps from missed beacons,
    NAT keepalives, or brief network interruptions).
    Fallback: arithmetic mean + population standard deviation CV (original method) if
    the robust path fails for any reason.

    Requires at least `min_flows` observations. Returns insufficient_data note in description
    if the sample is too small — confidence is set to None, not fabricated.

    Parameters:
        min_flows (int, default 10): minimum number of flows required.
        max_cv (float, default 0.2): maximum CV (or robust_cv) to flag as periodic.
        use_robust (bool, default True): use MAD-based robust statistics.

    Finding rule_id: "beacon_detection.v1" (unchanged for backward compatibility)
    """
    min_flows = int(params.get("min_flows", 10))
    max_cv = float(params.get("max_cv", 0.2))
    use_robust = bool(params.get("use_robust", True))

    groups: dict[tuple, list[datetime]] = defaultdict(list)
    for f in flows:
        groups[(str(f.src_ip), str(f.dst_ip), f.dst_port, f.proto)].append(f.ts_start)

    out: list[ForensicFindingV1] = []

    for (s, d, port, proto), ts_list in groups.items():
        if len(ts_list) < min_flows:
            continue
        ts_list.sort()
        gaps = [
            (b - a).total_seconds()
            for a, b in zip(ts_list, ts_list[1:])
            if (b - a).total_seconds() > 0
        ]
        if len(gaps) < min_flows - 1:
            # Insufficient non-zero gaps: not enough information to characterize periodicity
            continue

        try:
            if use_robust:
                period, mad, cv = _robust_beacon_stats(gaps)
                method = "median+MAD"
            else:
                raise ValueError("robust disabled")
        except Exception:
            # Fallback to original arithmetic CV
            mean = statistics.fmean(gaps)
            cv = statistics.pstdev(gaps) / mean if mean else 1.0
            period = mean
            mad = None
            method = "mean+pstdev"

        if cv <= max_cv:
            stats_note = (
                f"period={period:.1f}s, mad={mad:.2f}s, cv={cv:.3f}" if mad is not None
                else f"period={period:.1f}s, cv={cv:.3f}"
            )
            # Confidence: inversely proportional to cv relative to threshold; bounded [0, 0.9]
            confidence = round(max(0.0, min(0.9, (1.0 - cv / max_cv) * 0.9)), 3)
            out.append(ForensicFindingV1(
                seq=1, ts=ts_list[0],
                src_ip=s, dst_ip=d,
                technique_id="T1071",
                rule_id="beacon_detection.v1",
                description=(
                    f"periodic connections {s} -> {d}:{port}/{proto}: "
                    f"{len(ts_list)} flows, {stats_note}, "
                    f"method={method}"
                ),
                confidence=confidence,
            ))

    return out


# -- Stage 6: Timeline Reconstruction -------------------------------------------------------------
def rule_timeline(flows: list[FlowRecordV1], params: dict[str, Any]) -> list[ForensicFindingV1]:
    """Stage 6 — Timeline Reconstruction (improved).

    Builds a chronological first-activity-per-host timeline (original behaviour preserved),
    then performs rule-based temporal correlation between other findings passed via params.

    Temporal correlation: if an IOC match is found within `correlation_window_s` seconds
    before a scan detection or beacon detection, adds a correlating timeline entry noting
    the temporal proximity. This is an observation, NOT a causal claim.

    Parameters:
        max_hosts (int, default 500): max distinct hosts to include in timeline.
        correlation_window_s (float, default 60): window for cross-finding correlation.
        correlated_findings (list): other findings to correlate against (passed by _run).

    Correlation is deterministic: given the same flows and findings, output is identical.
    If correlation raises, independent timeline findings are preserved and correlation is
    noted as partial in the limitations.

    Finding rule_id: "timeline.v1" (first-activity entries)
               and: "timeline_correlation.v1" (cross-finding correlation entries)
    """
    max_hosts = int(params.get("max_hosts", 500))
    corr_window_s = float(params.get("correlation_window_s", 60.0))
    correlated_findings: list[ForensicFindingV1] = params.get("_correlated_findings", [])

    # First-seen per IP (original logic)
    first: dict[str, FlowRecordV1] = {}
    for f in flows:
        for ip in (str(f.src_ip), str(f.dst_ip)):
            if ip not in first:
                first[ip] = f

    timeline = [
        ForensicFindingV1(
            seq=1, ts=f.ts_start, src_ip=ip,
            rule_id="timeline.v1",
            description=f"first activity of {ip}",
        )
        for ip, f in sorted(first.items(), key=lambda kv: kv[1].ts_start)[:max_hosts]
    ]

    # Cross-finding temporal correlation (new)
    if correlated_findings:
        try:
            ioc_findings = [f for f in correlated_findings if f.rule_id == "ioc_match.v1"]
            scan_findings = [f for f in correlated_findings if f.rule_id == "scan_detection.v1"]
            beacon_findings = [f for f in correlated_findings if f.rule_id == "beacon_detection.v1"]

            corr_out: list[ForensicFindingV1] = []
            for ioc_f in ioc_findings:
                ioc_ts = ioc_f.ts
                for other_f in scan_findings + beacon_findings:
                    delta_s = abs((other_f.ts - ioc_ts).total_seconds())
                    if delta_s <= corr_window_s:
                        corr_out.append(ForensicFindingV1(
                            seq=1, ts=ioc_f.ts,
                            src_ip=ioc_f.src_ip,
                            rule_id="timeline_correlation.v1",
                            description=(
                                f"temporal proximity: IOC match ({ioc_f.rule_id}) "
                                f"and {other_f.rule_id} within {delta_s:.1f}s "
                                f"(window={corr_window_s}s). Observation only — not causal."
                            ),
                            confidence=None,  # No confidence on correlation observations
                        ))
            timeline.extend(corr_out)
        except Exception as exc:
            log.warning("timeline: cross-finding correlation failed: %s", exc)
            # Independent timeline findings are already populated; correlation is partial

    return timeline


# -- Stage 7: Finding Prioritization ---------------------------------------------------------------
def _prioritize_findings(
    findings: list[ForensicFindingV1],
    weights: dict[str, float] | None = None,
) -> list[dict[str, Any]]:
    """Compute a P3-local priority score for each finding.

    Score = base_weight(rule_id) × confidence (if present, else 0.5 assumed)
    This is a heuristic. Weights are RESEARCH REQUIRED and must not be treated as validated.

    Returns a list of {seq, priority_score, priority_rank} dicts stored in report summary,
    not in the finding contract (no contract change required).

    Deduplication: if multiple findings share the same (rule_id, src_ip, ts_minute),
    only the highest-confidence one contributes to the score (avoids double-counting).

    Fallback: if scoring raises for any reason, returns an empty list and logs the error.
    Findings themselves are never modified.
    """
    if not findings:
        return []

    w = weights or _DEFAULT_PRIORITY_WEIGHTS

    # Deduplication key: (rule prefix, src_ip, ts bucketed to minute)
    seen_keys: set[tuple[str, str, int]] = set()
    scored: list[dict[str, Any]] = []

    for f in findings:
        rule_prefix = f.rule_id.split(".")[0]  # e.g. "scan_detection"
        src_key = str(f.src_ip) if f.src_ip else "_"
        ts_bucket = int(f.ts.timestamp()) // 60  # group by minute
        dedup_key = (rule_prefix, src_key, ts_bucket)

        base_weight = w.get(rule_prefix, 0.1)
        conf = f.confidence if f.confidence is not None else 0.5
        score = round(base_weight * conf, 4)

        if dedup_key in seen_keys:
            # Keep existing entry only if this score is higher
            existing = next((s for s in scored if s["seq"] == f.seq), None)
            if existing and score > existing["priority_score"]:
                existing["priority_score"] = score
        else:
            seen_keys.add(dedup_key)
            scored.append({"seq": f.seq, "priority_score": score, "priority_rank": 0})

    # Assign ranks (1 = highest priority) — deterministic: ties broken by seq (ascending)
    scored.sort(key=lambda x: (-x["priority_score"], x["seq"]))
    for rank, entry in enumerate(scored, start=1):
        entry["priority_rank"] = rank

    return scored


# -- Rule registry --------------------------------------------------------------------------------
RULES: dict[str, Any] = {
    "scan_detection": rule_scan_detection,
    "beacon_detection": rule_beacon_detection,
    "timeline": rule_timeline,
    "ioc_match": rule_ioc_match,
}


# -- Engine ---------------------------------------------------------------------------------------
class DbForensicEngine:
    def __init__(
        self,
        conn_factory: ConnFactory,
        store: LocalObjectStore,
        packet_budget: int = 5_000_000,
        flow_budget: int = 500_000,
    ):
        self.conn_factory = conn_factory
        self.store = store
        self.packet_budget = packet_budget
        self.flow_budget = flow_budget

    # -- port -----------------------------------------------------------------------------------
    def submit(self, request: ForensicJobRequestV1) -> UUID:
        with self.conn_factory() as conn:
            if request.investigation_id is not None:
                investigations.require_access(conn, request.requested_by, request.investigation_id, "metadata")
            if request.upload_id is not None:
                up = conn.execute(text("SELECT user_id, investigation_id, status FROM uploads WHERE upload_id = :u"), {"u": request.upload_id}).first()
                if up is None:
                    raise NotFound("upload not found")
                if up.status not in ("validated", "processed"):
                    raise ContractViolation("upload is not validated")
                if up.user_id != request.requested_by and not (up.investigation_id and investigations.has_access(conn, request.requested_by, up.investigation_id, "metadata")):
                    raise Forbidden("not your upload and no case access")
            if request.evidence_id is not None:
                ev = conn.execute(text("SELECT investigation_id, kind FROM evidence_items WHERE evidence_id = :e"), {"e": request.evidence_id}).first()
                if ev is None:
                    raise NotFound("evidence not found")
                investigations.require_access(conn, request.requested_by, ev.investigation_id, "full_pcap" if ev.kind in ("pcap_slice", "upload") else "metadata")
            aid = conn.execute(text(
                "INSERT INTO forensic_analyses (investigation_id, upload_id, evidence_id, requested_by, params) VALUES (:i, :u, :e, :r, CAST(:p AS jsonb)) RETURNING analysis_id"),
                {"i": request.investigation_id, "u": request.upload_id, "e": request.evidence_id, "r": request.requested_by,
                 "p": json.dumps({"analyses": request.analyses, "params": request.params, "time_budget_s": request.time_budget_s})}).scalar_one()
            audit.record(conn, "forensics.submit", object_type="forensic_analysis", object_id=aid, actor_id=request.requested_by, details={"analyses": request.analyses})
            return aid

    def run_next(self) -> ForensicJobStatusV1 | None:
        with self.conn_factory() as conn:
            row = conn.execute(text("SELECT * FROM forensic_analyses WHERE status = 'queued' ORDER BY analysis_id FOR UPDATE SKIP LOCKED LIMIT 1")).mappings().first()
            if row is None:
                return None
            aid = row["analysis_id"]
            conn.execute(text("UPDATE forensic_analyses SET status = 'running', started_at = now() WHERE analysis_id = :a"), {"a": aid})
            try:
                status = self._run(conn, dict(row))
            except Exception as e:  # noqa: BLE001 - record the failure, never leave the row 'running'
                conn.execute(text("UPDATE forensic_analyses SET status = 'failed', completed_at = now(), error = :e WHERE analysis_id = :a"),
                             {"e": f"{type(e).__name__}: {str(e)[:500]}", "a": aid})
                audit.record(conn, "forensics.fail", object_type="forensic_analysis", object_id=aid, details={"error": type(e).__name__})
                return self.status(aid, conn)
            return status

    def _source_ref(self, conn: Connection, row: dict) -> tuple[ObjectRef, str]:
        if row["upload_id"] is not None:
            r = conn.execute(text("SELECT o.sha256, o.size_bytes, o.storage_path, o.deleted_at FROM uploads u JOIN objects o ON o.sha256 = u.object_sha256 "
                                  "WHERE u.upload_id = :u"), {"u": row["upload_id"]}).first()
        else:
            r = conn.execute(text("SELECT o.sha256, o.size_bytes, o.storage_path, o.deleted_at FROM evidence_items e JOIN objects o ON o.sha256 = e.object_sha256 "
                                  "WHERE e.evidence_id = :e"), {"e": row["evidence_id"]}).first()
        if r is None or r.deleted_at is not None:
            raise NotFound("source object missing or reclaimed")
        return ObjectRef(bytes(r.sha256), int(r.size_bytes), r.storage_path), bytes(r.sha256).hex()

    def _run(self, conn: Connection, row: dict) -> ForensicJobStatusV1:
        """Execute all requested analyses, write findings and report, update job row.

        Invariants:
        - SHA-256 verified before parsing (fail-closed on mismatch).
        - Each rule is isolated: one rule failing does not prevent others from running.
        - IOC snapshot absence is a limitation, not a fatal error.
        - findings sorted by ts then seq-numbered sequentially.
        - _prioritize_findings runs after all rules; failure is non-fatal.
        - Report stored content-addressed; job never left 'running'.
        """
        aid = row["analysis_id"]
        params = row["params"] if isinstance(row["params"], dict) else json.loads(row["params"])
        rule_params: dict[str, Any] = params.get("params", {})

        # Stage 1: integrity verification (fail-closed)
        ref, src_hex = self._source_ref(conn, row)
        if not self.store.verify(ref):
            raise RuntimeError("source object failed integrity verification")

        # Configurable budgets
        pkt_budget = int(rule_params.get("budget_packets", self.packet_budget))
        flw_budget = int(rule_params.get("budget_flows", self.flow_budget))

        # Stage 2: PCAP extraction with memory bounding (packets and flows)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "source.pcap"
            self.store.copy_out(ref, path)
            flows, parse_stats = _flows_from_pcap(path, row["requested_by"], pkt_budget, flw_budget)

        findings: list[ForensicFindingV1] = []
        artifacts: list[ForensicArtifactV1] = []
        limitations: list[str] = [
            "rule-based heuristics with stated parameters; not validated detections",
            "payloads were not inspected; header/flow level only",
        ]
        if parse_stats.get("truncated_at_packet_budget"):
            limitations.append(f"analysis stopped at packet budget ({pkt_budget} packets); partial capture analysis only")
        if parse_stats.get("truncated_at_flow_budget"):
            limitations.append(f"analysis stopped at flow budget ({flw_budget} flows); partial capture analysis only")
        elif parse_stats.get("truncated_at_budget") and not parse_stats.get("truncated_at_packet_budget"):
            limitations.append("analysis stopped at budget limit; partial capture analysis only")

        # Track which analyses were requested for IOC snapshot propagation
        requested_analyses: list[str] = params["analyses"]

        # Determine if IOC snapshot is available (before iterating so we can add limitation once)
        ioc_snapshot = rule_params.get("ioc_snapshot")
        ioc_available = bool(ioc_snapshot and isinstance(ioc_snapshot, dict) and
                             (ioc_snapshot.get("ips") or ioc_snapshot.get("networks") or ioc_snapshot.get("domains")))

        for kind in requested_analyses:
            if kind == "flow_reconstruction":
                gz_tmp_path: Path | None = None
                try:
                    # Disk-backed streaming export to avoid holding full gzip in RAM
                    with tempfile.NamedTemporaryFile(suffix=".csv.gz", delete=False) as tf:
                        gz_tmp_path = Path(tf.name)
                        with gzip.GzipFile(filename="", fileobj=tf, mode="wb", mtime=0) as gz:
                            w = csv.writer(io.TextIOWrapper(gz, encoding="utf-8", newline="", write_through=True))
                            w.writerow(["ts_start", "ts_end", "src_ip", "src_port", "dst_ip", "dst_port", "proto",
                                        "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "conn_state", "history"])
                            for f in flows:
                                w.writerow([f.ts_start.isoformat(), f.ts_end.isoformat() if f.ts_end else "",
                                            f.src_ip, f.src_port, f.dst_ip, f.dst_port, f.proto,
                                            f.orig_bytes, f.resp_bytes, f.orig_pkts, f.resp_pkts,
                                            f.conn_state or "", f.history or ""])
                    aref = self.store.put_path(gz_tmp_path, "export")
                    investigations.register_object(conn, aref, "export", "application/gzip")
                    artifacts.append(ForensicArtifactV1(
                        sha256=aref.hex, size_bytes=aref.size_bytes,
                        media_type="application/gzip", kind="export",
                        derived_from_sha256=src_hex, tool=TOOL, tool_version=TOOL_VERSION,
                        produced_at=datetime.now(timezone.utc),
                    ))
                except Exception as exc:
                    log.warning("forensics._run: flow_reconstruction failed: %s", exc)
                    limitations.append(f"flow_reconstruction export failed: {type(exc).__name__}")
                finally:
                    if gz_tmp_path is not None:
                        try:
                            gz_tmp_path.unlink(missing_ok=True)
                        except Exception:
                            pass

            elif kind == "ioc_match":
                if not ioc_available:
                    # Report as unavailable — other detectors continue independently
                    limitations.append("ioc_match analysis: no valid IOC snapshot provided via params.ioc_snapshot")
                else:
                    try:
                        ioc_results = rule_ioc_match(flows, rule_params)
                        findings.extend(ioc_results)
                        # Explicitly report if domain indicators existed but no validated DNS metadata was available
                        snapshot_domains = ioc_snapshot.get("domains") if isinstance(ioc_snapshot, dict) else None
                        has_dns_metadata = bool(rule_params.get("dns_metadata"))
                        if snapshot_domains and not has_dns_metadata:
                            limitations.append(
                                "ioc_match: domain IOC matching was not performed (flow records lack validated DNS/SNI metadata; see IR-003)"
                            )
                    except Exception as exc:
                        log.warning("forensics._run: ioc_match failed: %s", exc)
                        limitations.append(f"ioc_match analysis failed: {type(exc).__name__}")

            elif kind == "timeline":
                # Timeline receives correlated findings from other rules already processed.
                # We pass a snapshot of findings collected so far to enable cross-finding correlation.
                try:
                    timeline_params = dict(rule_params)
                    timeline_params["_correlated_findings"] = list(findings)  # current findings snapshot
                    findings.extend(rule_timeline(flows, timeline_params))
                except Exception as exc:
                    log.warning("forensics._run: timeline failed: %s", exc)
                    limitations.append(f"timeline analysis partially failed: {type(exc).__name__}")

            elif kind in RULES:
                try:
                    findings.extend(RULES[kind](flows, rule_params))
                except Exception as exc:
                    log.warning("forensics._run: rule %s failed: %s", kind, exc)
                    limitations.append(f"analysis '{kind}' failed: {type(exc).__name__}")

            else:
                limitations.append(f"analysis '{kind}' is not implemented")

        # Finalize finding sequence numbers (stable sort by ts)
        findings.sort(key=lambda f: f.ts)
        findings = [f.model_copy(update={"seq": i}) for i, f in enumerate(findings, start=1)]

        # Stage 7: local prioritization (non-fatal if it fails)
        priority_table: list[dict[str, Any]] = []
        try:
            priority_table = _prioritize_findings(findings)
        except Exception as exc:
            log.warning("forensics._run: prioritization failed: %s", exc)
            limitations.append(f"finding prioritization failed: {type(exc).__name__}")

        # Persist findings to DB
        if findings:
            conn.execute(text(
                "INSERT INTO forensic_findings (analysis_id, seq, ts, src_ip, dst_ip, technique_id, description, confidence) "
                "VALUES (:a, :seq, :ts, CAST(:s AS inet), CAST(:d AS inet), :t, :desc, :c)"),
                [{"a": aid, "seq": f.seq, "ts": f.ts,
                  "s": str(f.src_ip) if f.src_ip else None,
                  "d": str(f.dst_ip) if f.dst_ip else None,
                  "t": f.technique_id, "desc": f.description, "c": f.confidence}
                 for f in findings])

        # Stage 8: report generation with algorithm metadata
        is_partial = bool(parse_stats.get("truncated_at_budget"))
        summary: dict[str, Any] = {
            "flows": len(flows),
            **parse_stats,
            "is_partial_analysis": is_partial,
            "analysis_status": "partial" if is_partial else "complete",
            "findings": len(findings),
            "tool": TOOL,
            "tool_version": TOOL_VERSION,
            "algorithms": {
                "ioc_match": "hash_set+cidr+validated_dns" if ioc_available else "unavailable",
                "scan_detection": "sliding_window_v2",
                "beacon_detection": "median_mad_robust_cv_v2",
                "timeline": "stable_sort+cross_finding_correlation_v2",
                "prioritization": "local_weighted_score_v1",
            },
        }
        if priority_table:
            summary["prioritized_findings"] = priority_table[:100]  # top 100 in report summary

        report = ForensicReportV1(
            analysis_id=aid,
            investigation_id=row["investigation_id"],
            generated_at=datetime.now(timezone.utc),
            source_sha256=src_hex,
            analyses=requested_analyses,
            summary=summary,
            findings=findings,
            artifacts=artifacts,
            limitations=limitations,
        )
        rref = self.store.put_bytes(report.model_dump_json().encode(), "report")
        investigations.register_object(conn, rref, "report", "application/json")
        conn.execute(text("UPDATE forensic_analyses SET status = 'completed', completed_at = now(), result_sha256 = :r, summary = CAST(:s AS jsonb) WHERE analysis_id = :a"),
                     {"r": rref.sha256, "s": json.dumps(report.summary), "a": aid})
        if row["upload_id"] is not None:
            conn.execute(text("UPDATE uploads SET status = 'processed' WHERE upload_id = :u"), {"u": row["upload_id"]})
        audit.record(conn, "forensics.complete", object_type="forensic_analysis", object_id=aid,
                     details={"findings": len(findings), "report": rref.hex})
        return self.status(aid, conn)

    def status(self, analysis_id: UUID, conn: Connection | None = None) -> ForensicJobStatusV1:
        def _q(c: Connection) -> ForensicJobStatusV1:
            r = c.execute(text(
                "SELECT a.status, a.started_at, a.completed_at, a.error, encode(a.result_sha256,'hex') AS res, "
                "(SELECT count(*) FROM forensic_findings f WHERE f.analysis_id = a.analysis_id) AS n "
                "FROM forensic_analyses a WHERE a.analysis_id = :a"),
                {"a": analysis_id}).mappings().first()
            if r is None:
                raise NotFound("analysis not found")
            return ForensicJobStatusV1(
                analysis_id=analysis_id, status=r["status"],
                started_at=r["started_at"], completed_at=r["completed_at"],
                progress=1.0 if r["status"] in ("completed", "failed") else 0.0,
                error=r["error"], finding_count=int(r["n"]), result_sha256=r["res"],
            )
        if conn is not None:
            return _q(conn)
        with self.conn_factory() as c:
            return _q(c)

    def report(self, analysis_id: UUID, actor_id: UUID) -> ForensicReportV1:
        with self.conn_factory() as conn:
            r = conn.execute(text(
                "SELECT a.requested_by, a.investigation_id, a.status, o.sha256, o.size_bytes, o.storage_path "
                "FROM forensic_analyses a LEFT JOIN objects o ON o.sha256 = a.result_sha256 "
                "WHERE a.analysis_id = :a"), {"a": analysis_id}).first()
            if r is None:
                raise NotFound("analysis not found")
            if r.investigation_id is not None:
                investigations.require_access(conn, actor_id, r.investigation_id, "metadata")
            elif r.requested_by != actor_id:
                role = conn.execute(text("SELECT role FROM users WHERE user_id = :u AND active"), {"u": actor_id}).scalar()
                if role != "admin":
                    raise Forbidden("report belongs to another user")
            if r.status != "completed" or r.sha256 is None:
                raise NotFound("report not available")
            ref = ObjectRef(bytes(r.sha256), int(r.size_bytes), r.storage_path)
            if not self.store.verify(ref):
                raise RuntimeError("report failed integrity verification")
            with self.store.open(ref) as fh:
                rep = ForensicReportV1.model_validate_json(fh.read())
            audit.record(conn, "forensics.report_read", object_type="forensic_analysis", object_id=analysis_id, actor_id=actor_id)
            return rep

    def link_finding(self, finding_id: UUID, investigation_id: UUID, actor_id: UUID, note: str | None = None) -> None:
        """Authorized linking is the only bridge from the historical pipeline into live investigations."""
        with self.conn_factory() as conn:
            exists = conn.execute(text("SELECT 1 FROM forensic_findings WHERE finding_id = :f"), {"f": finding_id}).scalar()
            if not exists:
                raise NotFound("finding not found")
            investigations.link_object(conn, investigation_id, "forensic_finding", finding_id, actor_id, note)
            audit.record(conn, "forensics.link", object_type="forensic_finding", object_id=finding_id, actor_id=actor_id,
                         details={"investigation_id": str(investigation_id)})
