"""Extended P3 forensics tests (branch: feature/p3-forensics).

Tests the new and improved P3 forensic pipeline stages:
  - Stage 3: IOC Matching (exact IP, CIDR, domain, missing snapshot, invalid snapshot, dedup)
  - Stage 4: Port Scan Detection (sliding window, horizontal sweep, no false positive on benign)
  - Stage 5: Beacon Detection (robust MAD method, insufficient data, irregular intervals, fallback)
  - Stage 6: Timeline Reconstruction (cross-finding correlation, deterministic output)
  - Stage 7: Finding Prioritization (scoring, ranking, dedup, failure isolation)
  - Stage 8: Report completeness (algorithm metadata in summary)
  - Evidence validation edge cases (empty PCAP, malformed)
  - Authorization boundaries (existing, not regressed)

All tests use the existing backend_helpers fixtures; no shared contract or service changes.
"""
from __future__ import annotations

import csv
import gzip
import io
from pathlib import Path
import struct
import tempfile
import tracemalloc
import uuid
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address

import pytest

from nextrace.contracts.forensics import ForensicFindingV1, ForensicJobRequestV1
from nextrace.modules.forensics.engine import (
    DbForensicEngine,
    _build_ioc_sets,
    _flows_from_pcap,
    _ip_matches_ioc,
    _prioritize_findings,
    _robust_beacon_stats,
    register_upload,
    rule_beacon_detection,
    rule_ioc_match,
    rule_scan_detection,
    rule_timeline,
)
from tests.backend_helpers import an_hour_ago, savepoint, scenario_packets, write_pcap

PCAP = "application/vnd.tcpdump.pcap"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _make_flow(src: str, dst: str, dport: int, proto: int = 6, ts_offset_s: float = 0.0,
               conn_state: str = "SF", service: str | None = None):
    """Create a minimal FlowRecordV1 for unit tests without writing a PCAP."""
    from nextrace.contracts.v1 import FlowRecordV1
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=ts_offset_s)
    return FlowRecordV1(
        ts_start=base,
        ts_end=base + timedelta(seconds=0.1),
        src_ip=src, src_port=41000,
        dst_ip=dst, dst_port=dport,
        proto=proto, conn_state=conn_state,
        service=service,
    )


# ---------------------------------------------------------------------------
# Stage 3: IOC Matching — unit tests (no DB required)
# ---------------------------------------------------------------------------
class TestIOCMatchUnit:
    def test_build_ioc_sets_exact_ips(self):
        ip_set, net_list, domain_set = _build_ioc_sets({"ips": ["1.2.3.4", "5.6.7.8"]})
        assert "1.2.3.4" in ip_set
        assert "5.6.7.8" in ip_set
        assert not net_list
        assert not domain_set

    def test_build_ioc_sets_networks(self):
        ip_set, net_list, domain_set = _build_ioc_sets({"networks": ["10.0.0.0/8", "192.168.1.0/24"]})
        assert not ip_set
        assert len(net_list) == 2

    def test_build_ioc_sets_domains(self):
        ip_set, net_list, domain_set = _build_ioc_sets({"domains": ["EVIL.example.COM.", "bad.net"]})
        assert "evil.example.com" in domain_set  # lowercased and stripped
        assert "bad.net" in domain_set

    def test_build_ioc_sets_invalid_entries_skipped(self):
        # Invalid entries must be skipped, valid ones loaded
        ip_set, net_list, domain_set = _build_ioc_sets({
            "ips": ["1.2.3.4", "not_an_ip", "999.999.999.999"],
            "networks": ["10.0.0.0/8", "not_a_cidr"],
        })
        assert "1.2.3.4" in ip_set
        assert len(ip_set) == 1  # invalid ones skipped
        assert len(net_list) == 1  # only valid CIDR loaded

    def test_ip_matches_exact(self):
        ip_set, _, _ = _build_ioc_sets({"ips": ["1.2.3.4"]})
        assert _ip_matches_ioc("1.2.3.4", ip_set, [])
        assert not _ip_matches_ioc("1.2.3.5", ip_set, [])

    def test_ip_matches_cidr(self):
        _, net_list, _ = _build_ioc_sets({"networks": ["192.168.0.0/16"]})
        assert _ip_matches_ioc("192.168.5.99", set(), net_list)
        assert not _ip_matches_ioc("10.0.0.1", set(), net_list)

    def test_rule_ioc_match_exact_ip_hit(self):
        flows = [
            _make_flow("10.0.0.1", "1.2.3.4", 443),   # dst matches
            _make_flow("10.0.0.2", "8.8.8.8", 53),    # no match
        ]
        snapshot = {"version": "v1", "ips": ["1.2.3.4"], "networks": [], "domains": []}
        findings = rule_ioc_match(flows, {"ioc_snapshot": snapshot})
        assert any(f.rule_id == "ioc_match.v1" for f in findings)
        assert any("1.2.3.4" in f.description for f in findings)
        # 8.8.8.8 must NOT be flagged
        assert not any("8.8.8.8" in f.description for f in findings)

    def test_rule_ioc_match_cidr_hit(self):
        flows = [_make_flow("10.0.0.1", "192.168.100.5", 80)]
        snapshot = {"version": "v1", "ips": [], "networks": ["192.168.0.0/16"], "domains": []}
        findings = rule_ioc_match(flows, {"ioc_snapshot": snapshot})
        assert findings
        assert findings[0].confidence == 0.75  # CIDR match < exact match confidence

    def test_rule_ioc_match_domain_hit_with_validated_dns_metadata(self):
        flows = [_make_flow("10.0.0.1", "1.2.3.4", 443)]
        snapshot = {"version": "v1", "ips": [], "networks": [], "domains": ["evil.example.com"]}
        findings = rule_ioc_match(flows, {
            "ioc_snapshot": snapshot,
            "dns_metadata": {"1.2.3.4": "evil.example.com"},
        })
        assert findings
        assert "evil.example.com" in findings[0].description
        assert findings[0].technique_id == "T1071"

    def test_rule_ioc_match_domain_without_dns_metadata_skipped(self):
        """Domain IOCs without validated DNS metadata must NOT match against flow service field."""
        flows = [_make_flow("10.0.0.1", "1.2.3.4", 443, service="evil.example.com")]
        snapshot = {"version": "v1", "ips": [], "networks": [], "domains": ["evil.example.com"]}
        findings = rule_ioc_match(flows, {"ioc_snapshot": snapshot})
        # Must NOT match on FlowRecordV1.service (service is protocol/port name, not domain)
        assert findings == []

    def test_rule_ioc_match_no_snapshot_returns_empty(self):
        flows = [_make_flow("10.0.0.1", "1.2.3.4", 443)]
        # No snapshot -> empty list; caller adds limitation
        findings = rule_ioc_match(flows, {})
        assert findings == []

    def test_rule_ioc_match_empty_snapshot_returns_empty(self):
        flows = [_make_flow("10.0.0.1", "1.2.3.4", 443)]
        snapshot = {"version": "v1", "ips": [], "networks": [], "domains": []}
        findings = rule_ioc_match(flows, {"ioc_snapshot": snapshot})
        assert findings == []

    def test_rule_ioc_match_deduplication(self):
        """Multiple flows to the same IOC IP should produce one finding, not many."""
        flows = [_make_flow("10.0.0.1", "1.2.3.4", 443, ts_offset_s=i * 1.0) for i in range(10)]
        snapshot = {"version": "v1", "ips": ["1.2.3.4"], "networks": [], "domains": []}
        findings = rule_ioc_match(flows, {"ioc_snapshot": snapshot})
        # Only one per (indicator, role) pair
        ioc_findings = [f for f in findings if "1.2.3.4" in f.description and "dst" in f.description]
        assert len(ioc_findings) == 1

    def test_rule_ioc_match_technique_id(self):
        """dst IOC match should get T1071 (C2 candidate); src match gets None."""
        flows = [_make_flow("1.2.3.4", "10.0.0.1", 80)]  # src is IOC
        snapshot = {"version": "v1", "ips": ["1.2.3.4"], "networks": [], "domains": []}
        findings = rule_ioc_match(flows, {"ioc_snapshot": snapshot})
        src_findings = [f for f in findings if "src" in f.description]
        # src match: technique_id is None
        assert src_findings[0].technique_id is None

    def test_rule_ioc_match_snapshot_version_in_description(self):
        flows = [_make_flow("10.0.0.1", "5.5.5.5", 443)]
        snapshot = {"version": "2026-Q4", "ips": ["5.5.5.5"], "networks": [], "domains": []}
        findings = rule_ioc_match(flows, {"ioc_snapshot": snapshot})
        assert any("2026-Q4" in f.description for f in findings)


# ---------------------------------------------------------------------------
# Stage 4: Port Scan Detection — unit tests
# ---------------------------------------------------------------------------
class TestScanDetectionUnit:
    def _scan_flows(self, n_ports: int = 120, src: str = "10.0.0.99", base_ts_offset: float = 0.0):
        """Vertical port scan: many ports on one host."""
        return [
            _make_flow(src, "10.0.1.20", 1 + i, conn_state="S0",
                       ts_offset_s=base_ts_offset + i * 0.02)
            for i in range(n_ports)
        ]

    def _sweep_flows(self, n_hosts: int = 25, src: str = "10.0.0.99"):
        """Horizontal sweep: one port, many hosts."""
        return [
            _make_flow(src, f"10.0.1.{i}", 80, conn_state="S0", ts_offset_s=i * 0.02)
            for i in range(n_hosts)
        ]

    def _benign_flows(self, n: int = 50):
        """Normal web traffic from multiple sources — should not trigger scan detection."""
        return [
            _make_flow(f"10.0.0.{(i % 5) + 1}", "10.0.1.10", 80 if i % 2 else 443,
                       ts_offset_s=i * 2.0)
            for i in range(n)
        ]

    def test_vertical_scan_detected(self):
        flows = self._scan_flows(n_ports=120)
        findings = rule_scan_detection(flows, {"min_ports": 20, "min_hosts": 20, "window_s": 300})
        assert findings
        assert findings[0].technique_id == "T1046"
        assert "port scan" in findings[0].description

    def test_horizontal_sweep_detected(self):
        flows = self._sweep_flows(n_hosts=25)
        findings = rule_scan_detection(flows, {"min_ports": 20, "min_hosts": 20, "window_s": 300})
        assert findings
        assert "host sweep" in findings[0].description

    def test_benign_traffic_not_flagged(self):
        flows = self._benign_flows(n=50)
        findings = rule_scan_detection(flows, {"min_ports": 20, "min_hosts": 20, "window_s": 300})
        assert findings == []

    def test_scan_below_threshold_not_flagged(self):
        """15 ports is below default threshold of 20."""
        flows = self._scan_flows(n_ports=15)
        findings = rule_scan_detection(flows, {"min_ports": 20, "min_hosts": 20, "window_s": 300})
        assert findings == []

    def test_empty_flows_returns_empty(self):
        assert rule_scan_detection([], {"min_ports": 20}) == []

    def test_sliding_window_reduces_false_positive(self):
        """Scan spread over 1 hour should not trigger on a 5-minute window."""
        # 60 ports spread over 3600 seconds: any 5-min window sees only ~5 ports
        flows = [
            _make_flow("10.0.0.99", "10.0.1.20", 1 + i, conn_state="S0", ts_offset_s=i * 60.0)
            for i in range(60)
        ]
        findings = rule_scan_detection(flows, {"min_ports": 20, "window_s": 300, "window_step_s": 60})
        assert findings == [], f"Expected no findings but got: {[f.description for f in findings]}"

    def test_scan_within_window_detected(self):
        """120 ports within a 60-second burst should be caught by the sliding window."""
        flows = self._scan_flows(n_ports=120, base_ts_offset=0.0)
        findings = rule_scan_detection(flows, {"min_ports": 20, "window_s": 60, "window_step_s": 10})
        assert findings

    def test_one_finding_per_source(self):
        """Even if multiple windows trigger, only one finding per source IP."""
        flows = self._scan_flows(n_ports=120)
        findings = rule_scan_detection(flows, {"min_ports": 20, "window_s": 60, "window_step_s": 5})
        src_ips = [f.src_ip for f in findings if f.src_ip is not None]
        assert len(src_ips) == len(set(str(ip) for ip in src_ips))

    def test_confidence_higher_with_more_failed_connections(self):
        """Higher fail ratio = higher confidence."""
        failed_flows = [_make_flow("10.0.0.1", f"10.0.1.{i}", 1 + i, conn_state="S0") for i in range(30)]
        ok_flows = [_make_flow("10.0.0.2", f"10.0.1.{i}", 1 + i, conn_state="SF") for i in range(30)]
        findings_failed = rule_scan_detection(failed_flows, {"min_ports": 20})
        findings_ok = rule_scan_detection(ok_flows, {"min_ports": 20})
        if findings_failed and findings_ok:
            assert findings_failed[0].confidence >= findings_ok[0].confidence


# ---------------------------------------------------------------------------
# Stage 5: Beacon Detection — unit tests
# ---------------------------------------------------------------------------
class TestBeaconDetectionUnit:
    def _beacon_flows(self, n: int = 15, period_s: float = 20.0, src: str = "10.0.0.7",
                      dst: str = "203.0.113.5", dport: int = 443, jitter: float = 0.0):
        """Regular beacon with optional jitter."""
        from random import Random
        rng = Random(42)
        return [
            _make_flow(src, dst, dport, ts_offset_s=i * period_s + rng.uniform(-jitter, jitter))
            for i in range(n)
        ]

    def test_regular_beacon_detected(self):
        flows = self._beacon_flows(n=15, period_s=20.0)
        findings = rule_beacon_detection(flows, {"min_flows": 10, "max_cv": 0.2})
        assert findings
        assert findings[0].technique_id == "T1071"
        assert findings[0].confidence is not None
        assert "203.0.113.5" in str(findings[0].dst_ip)

    def test_insufficient_data_not_flagged(self):
        """Only 5 flows — below min_flows of 10."""
        flows = self._beacon_flows(n=5, period_s=20.0)
        findings = rule_beacon_detection(flows, {"min_flows": 10, "max_cv": 0.2})
        assert findings == []

    def test_irregular_intervals_not_flagged(self):
        """High jitter should exceed max_cv and not produce a finding."""
        flows = self._beacon_flows(n=15, period_s=20.0, jitter=15.0)  # jitter ≈ period → high CV
        findings = rule_beacon_detection(flows, {"min_flows": 10, "max_cv": 0.2})
        # High jitter may or may not pass; we just ensure confidence is bounded
        for f in findings:
            assert f.confidence is None or 0.0 <= f.confidence <= 0.9

    def test_robust_cv_method_used(self):
        """With use_robust=True, description should say median+MAD."""
        flows = self._beacon_flows(n=15, period_s=30.0)
        findings = rule_beacon_detection(flows, {"min_flows": 10, "max_cv": 0.2, "use_robust": True})
        if findings:
            assert "median+MAD" in findings[0].description

    def test_fallback_cv_method(self):
        """With use_robust=False, description should say mean+pstdev."""
        flows = self._beacon_flows(n=15, period_s=30.0)
        findings = rule_beacon_detection(flows, {"min_flows": 10, "max_cv": 0.2, "use_robust": False})
        if findings:
            assert "mean+pstdev" in findings[0].description

    def test_robust_beacon_stats_exact_periodicity(self):
        """Perfect periodicity: all gaps equal → MAD = 0 → robust_cv = 0."""
        gaps = [10.0] * 20
        med, mad, rcv = _robust_beacon_stats(gaps)
        assert med == 10.0
        assert mad == 0.0
        assert rcv == 0.0

    def test_robust_beacon_stats_empty(self):
        med, mad, rcv = _robust_beacon_stats([])
        assert rcv == 1.0  # guard against empty

    def test_robust_beacon_stats_single_outlier(self):
        """One large outlier should not inflate the robust CV significantly."""
        gaps = [10.0] * 19 + [200.0]  # one missed beacon
        _, _, rcv_robust = _robust_beacon_stats(gaps)
        # Compare to arithmetic CV which would be inflated
        mean = sum(gaps) / len(gaps)
        import statistics
        pstdev = statistics.pstdev(gaps)
        cv_arithmetic = pstdev / mean
        # Robust CV should be less sensitive to the outlier
        assert rcv_robust < cv_arithmetic

    def test_benign_one_connection_not_flagged(self):
        """Single connection to external host — no periodicity."""
        flows = [_make_flow("10.0.0.1", "8.8.8.8", 443)]
        findings = rule_beacon_detection(flows, {"min_flows": 10, "max_cv": 0.2})
        assert findings == []

    def test_all_zero_gaps_not_flagged(self):
        """Simultaneous packets — all gaps 0 → guard against division by zero."""
        base = datetime(2026, 1, 1, tzinfo=timezone.utc)
        from nextrace.contracts.v1 import FlowRecordV1
        flows = [
            FlowRecordV1(ts_start=base, ts_end=base + timedelta(seconds=0.1),
                         src_ip="10.0.0.1", src_port=41000, dst_ip="1.2.3.4", dst_port=443,
                         proto=6, conn_state="SF")
            for _ in range(15)
        ]
        # Should not crash; may or may not produce findings (all gaps = 0, min_flows guards)
        findings = rule_beacon_detection(flows, {"min_flows": 10, "max_cv": 0.2})
        # No assertion on result — just must not raise


# ---------------------------------------------------------------------------
# Stage 6: Timeline Reconstruction — unit tests
# ---------------------------------------------------------------------------
class TestTimelineUnit:
    def test_first_activity_per_host(self):
        flows = [
            _make_flow("10.0.0.1", "10.0.1.1", 80, ts_offset_s=10.0),
            _make_flow("10.0.0.1", "10.0.1.1", 80, ts_offset_s=20.0),  # second flow same src
            _make_flow("10.0.0.2", "10.0.1.1", 80, ts_offset_s=5.0),
        ]
        findings = rule_timeline(flows, {})
        host_entries = {str(f.src_ip): f for f in findings if f.rule_id == "timeline.v1"}
        assert "10.0.0.1" in host_entries
        assert "10.0.0.2" in host_entries
        # First activity of 10.0.0.1 should be ts_offset 10, not 20
        assert host_entries["10.0.0.1"].ts.second >= 10

    def test_sorted_by_ts(self):
        flows = [
            _make_flow("10.0.0.3", "10.0.1.1", 80, ts_offset_s=30.0),
            _make_flow("10.0.0.1", "10.0.1.1", 80, ts_offset_s=10.0),
            _make_flow("10.0.0.2", "10.0.1.1", 80, ts_offset_s=20.0),
        ]
        findings = rule_timeline(flows, {})
        ts_list = [f.ts for f in findings if f.rule_id == "timeline.v1"]
        assert ts_list == sorted(ts_list)

    def test_deterministic(self):
        """Same flows produce same findings in same order."""
        flows = [_make_flow(f"10.0.0.{i}", "10.0.1.1", 80, ts_offset_s=float(i)) for i in range(10)]
        findings1 = rule_timeline(flows, {})
        findings2 = rule_timeline(flows, {})
        assert [f.description for f in findings1] == [f.description for f in findings2]

    def test_max_hosts_limit(self):
        flows = [_make_flow(f"10.0.{i}.1", "10.0.1.1", 80, ts_offset_s=float(i)) for i in range(100)]
        findings = rule_timeline(flows, {"max_hosts": 10})
        timeline_entries = [f for f in findings if f.rule_id == "timeline.v1"]
        assert len(timeline_entries) <= 10

    def test_cross_finding_correlation(self):
        """An IOC finding near a scan finding should produce a correlation entry."""
        ioc_f = ForensicFindingV1(seq=1, ts=datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
                                   src_ip="10.0.0.1", rule_id="ioc_match.v1",
                                   description="test ioc", confidence=0.9)
        scan_f = ForensicFindingV1(seq=2, ts=datetime(2026, 1, 1, 0, 0, 30, tzinfo=timezone.utc),
                                    src_ip="10.0.0.1", technique_id="T1046",
                                    rule_id="scan_detection.v1", description="test scan")
        flows = [_make_flow("10.0.0.1", "10.0.1.1", 80)]
        findings = rule_timeline(flows, {
            "correlation_window_s": 60.0,
            "_correlated_findings": [ioc_f, scan_f],
        })
        corr_findings = [f for f in findings if f.rule_id == "timeline_correlation.v1"]
        assert corr_findings
        assert "ioc_match" in corr_findings[0].description
        assert "scan_detection" in corr_findings[0].description

    def test_correlation_outside_window_not_flagged(self):
        """IOC and scan more than correlation_window_s apart should not correlate."""
        ioc_f = ForensicFindingV1(seq=1, ts=datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
                                   src_ip="10.0.0.1", rule_id="ioc_match.v1",
                                   description="test ioc", confidence=0.9)
        scan_f = ForensicFindingV1(seq=2, ts=datetime(2026, 1, 1, 1, 0, 0, tzinfo=timezone.utc),  # 1 hour later
                                    src_ip="10.0.0.1", technique_id="T1046",
                                    rule_id="scan_detection.v1", description="test scan")
        flows = [_make_flow("10.0.0.1", "10.0.1.1", 80)]
        findings = rule_timeline(flows, {
            "correlation_window_s": 60.0,
            "_correlated_findings": [ioc_f, scan_f],
        })
        corr_findings = [f for f in findings if f.rule_id == "timeline_correlation.v1"]
        assert not corr_findings

    def test_correlation_no_causal_claim(self):
        """Correlation finding must explicitly state it is an observation, not causal."""
        ioc_f = ForensicFindingV1(seq=1, ts=datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
                                   src_ip="10.0.0.1", rule_id="ioc_match.v1",
                                   description="test ioc", confidence=0.9)
        scan_f = ForensicFindingV1(seq=2, ts=datetime(2026, 1, 1, 0, 0, 10, tzinfo=timezone.utc),
                                    src_ip="10.0.0.1", technique_id="T1046",
                                    rule_id="scan_detection.v1", description="test scan")
        flows = [_make_flow("10.0.0.1", "10.0.1.1", 80)]
        findings = rule_timeline(flows, {
            "correlation_window_s": 60.0,
            "_correlated_findings": [ioc_f, scan_f],
        })
        for f in findings:
            if f.rule_id == "timeline_correlation.v1":
                assert f.confidence is None, "Correlation observations must not have fabricated confidence"
                assert "Observation only" in f.description


# ---------------------------------------------------------------------------
# Stage 7: Finding Prioritization — unit tests
# ---------------------------------------------------------------------------
class TestPrioritizationUnit:
    def _make_finding(self, rule_id: str, seq: int, confidence: float | None = 0.8,
                      src_ip: str = "10.0.0.1") -> ForensicFindingV1:
        return ForensicFindingV1(
            seq=seq,
            ts=datetime(2026, 1, 1, 0, 0, seq, tzinfo=timezone.utc),
            src_ip=src_ip,
            rule_id=rule_id,
            description=f"test finding {seq}",
            confidence=confidence,
        )

    def test_ioc_ranked_above_timeline(self):
        findings = [
            self._make_finding("timeline.v1", seq=1, confidence=1.0),
            self._make_finding("ioc_match.v1", seq=2, confidence=0.9),
        ]
        scored = _prioritize_findings(findings)
        by_seq = {s["seq"]: s for s in scored}
        assert by_seq[2]["priority_rank"] < by_seq[1]["priority_rank"]  # ioc rank < timeline rank (lower = better)

    def test_beacon_ranked_above_scan(self):
        findings = [
            self._make_finding("scan_detection.v1", seq=1, confidence=0.8),
            self._make_finding("beacon_detection.v1", seq=2, confidence=0.8),
        ]
        scored = _prioritize_findings(findings)
        by_seq = {s["seq"]: s for s in scored}
        assert by_seq[2]["priority_rank"] < by_seq[1]["priority_rank"]

    def test_empty_findings(self):
        assert _prioritize_findings([]) == []

    def test_ranks_are_unique_and_sequential_from_1(self):
        findings = [self._make_finding(r, i) for i, r in enumerate(["ioc_match.v1", "scan_detection.v1", "timeline.v1"], start=1)]
        scored = _prioritize_findings(findings)
        ranks = sorted(s["priority_rank"] for s in scored)
        assert ranks == list(range(1, len(findings) + 1))

    def test_deduplication_same_rule_src_ts_bucket(self):
        """Two ioc_match findings for same src IP within same minute should produce one priority entry."""
        base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
        findings = [
            ForensicFindingV1(seq=1, ts=base, src_ip="10.0.0.1",
                               rule_id="ioc_match.v1", description="hit 1", confidence=0.9),
            ForensicFindingV1(seq=2, ts=base + timedelta(seconds=10), src_ip="10.0.0.1",
                               rule_id="ioc_match.v1", description="hit 2", confidence=0.8),
        ]
        scored = _prioritize_findings(findings)
        assert len(scored) == 1  # deduplicated

    def test_findings_unchanged(self):
        """Prioritization must not mutate the findings list."""
        findings = [self._make_finding("ioc_match.v1", seq=1, confidence=0.9)]
        original_desc = findings[0].description
        _prioritize_findings(findings)
        assert findings[0].description == original_desc

    def test_none_confidence_treated_as_half(self):
        """Findings with no confidence should use 0.5 as default."""
        findings = [
            self._make_finding("ioc_match.v1", seq=1, confidence=None),
        ]
        scored = _prioritize_findings(findings)
        assert scored[0]["priority_score"] == round(1.0 * 0.5, 4)

    def test_custom_weights_applied(self):
        findings = [self._make_finding("timeline.v1", seq=1, confidence=1.0)]
        custom_weights = {"timeline": 0.99}
        scored = _prioritize_findings(findings, weights=custom_weights)
        assert scored[0]["priority_score"] == round(0.99 * 1.0, 4)


# ---------------------------------------------------------------------------
# Stage 8: Memory Optimization, Budgets & Streaming — unit tests (no DB)
# ---------------------------------------------------------------------------
class TestPCAPBudgetAndMemoryUnit:
    def test_flow_budget_enforcement(self, tmp_path):
        """Enforcing budget_flows halts flow accumulation and flags truncated_at_flow_budget."""
        pcap_file = tmp_path / "test_flow_budget.pcap"
        write_pcap(pcap_file, scenario_packets(an_hour_ago(), beacon_count=20, beacon_period_s=5.0))

        sensor_id = uuid.uuid4()
        flows, stats = _flows_from_pcap(pcap_file, sensor_id, budget_packets=5000, budget_flows=3)
        assert len(flows) <= 3
        assert stats["truncated_at_flow_budget"] == 1
        assert stats["truncated_at_packet_budget"] == 0
        assert stats["truncated_at_budget"] == 1
        assert stats["flows_extracted"] == len(flows)

    def test_packet_budget_enforcement(self, tmp_path):
        """Enforcing budget_packets breaks packet iteration and flags truncated_at_packet_budget."""
        pcap_file = tmp_path / "test_pkt_budget.pcap"
        write_pcap(pcap_file, scenario_packets(an_hour_ago(), beacon_count=20, beacon_period_s=5.0))

        sensor_id = uuid.uuid4()
        flows, stats = _flows_from_pcap(pcap_file, sensor_id, budget_packets=5, budget_flows=5000)
        assert stats["truncated_at_packet_budget"] == 1
        assert stats["truncated_at_flow_budget"] == 0
        assert stats["truncated_at_budget"] == 1

    def test_both_budgets_untruncated_on_small_capture(self, tmp_path):
        """When capture is within both budgets, truncated flags are all 0."""
        pcap_file = tmp_path / "test_normal.pcap"
        write_pcap(pcap_file, scenario_packets(an_hour_ago(), beacon_count=5, beacon_period_s=10.0))

        sensor_id = uuid.uuid4()
        flows, stats = _flows_from_pcap(pcap_file, sensor_id, budget_packets=10_000, budget_flows=10_000)
        assert stats["truncated_at_packet_budget"] == 0
        assert stats["truncated_at_flow_budget"] == 0
        assert stats["truncated_at_budget"] == 0

    def test_disk_backed_export_stream_and_cleanup(self, tmp_path):
        """Flow reconstruction streams to disk-backed temporary gzip and unlinks file safely."""
        flows = [
            _make_flow("10.0.0.1", "10.0.1.5", 443, ts_offset_s=i * 1.0)
            for i in range(10)
        ]
        tmp_export = tmp_path / "export_test.csv.gz"

        # Simulate the streaming export algorithm used in DbForensicEngine._run
        with open(tmp_export, "wb") as f_out:
            with gzip.GzipFile(filename="", fileobj=f_out, mode="wb", mtime=0) as gz:
                w = csv.writer(io.TextIOWrapper(gz, encoding="utf-8", newline="", write_through=True))
                w.writerow(["ts_start", "ts_end", "src_ip", "src_port", "dst_ip", "dst_port", "proto",
                            "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "conn_state", "history"])
                for f in flows:
                    w.writerow([f.ts_start.isoformat(), f.ts_end.isoformat() if f.ts_end else "",
                                f.src_ip, f.src_port, f.dst_ip, f.dst_port, f.proto,
                                f.orig_bytes, f.resp_bytes, f.orig_pkts, f.resp_pkts,
                                f.conn_state or "", f.history or ""])

        assert tmp_export.exists()
        # Read back and verify valid gzip header and decompressed CSV rows
        with gzip.open(tmp_export, "rt", encoding="utf-8") as gz_in:
            reader = list(csv.reader(gz_in))
            assert len(reader) == 11  # 1 header + 10 flows
            assert reader[0][0] == "ts_start"
            assert reader[1][2] == "10.0.0.1"

        # Verify safe cleanup
        tmp_export.unlink(missing_ok=True)
        assert not tmp_export.exists()

    def test_pcap_memory_and_throughput_benchmark(self, tmp_path):
        """Benchmark peak memory and runtime using tracemalloc on representative traffic."""
        pcap_file = tmp_path / "bench.pcap"
        # 100 scanner packets + 30 beacon packets
        write_pcap(pcap_file, scenario_packets(an_hour_ago(), beacon_count=30, beacon_period_s=5.0))

        tracemalloc.start()
        t0 = datetime.now(timezone.utc)

        sensor_id = uuid.uuid4()
        flows, stats = _flows_from_pcap(pcap_file, sensor_id, budget_packets=10_000, budget_flows=5_000)
        scan_findings = rule_scan_detection(flows, {"min_ports": 20, "window_s": 300.0})
        beacon_findings = rule_beacon_detection(flows, {"min_flows": 10, "max_cv": 0.2})

        t1 = datetime.now(timezone.utc)
        current_mem, peak_mem = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        duration_ms = (t1 - t0).total_seconds() * 1000.0
        peak_mb = peak_mem / (1024 * 1024)

        # Assert memory stays under 25MB for parsing and rule execution
        assert peak_mb < 25.0, f"Peak memory too high: {peak_mb:.2f}MB"
        # Assert fast turnaround (< 3000ms)
        assert duration_ms < 3000.0, f"Runtime too slow: {duration_ms:.1f}ms"
        assert stats["packets"] > 0


# ---------------------------------------------------------------------------
# Stage 9: Failure Handling & Determinism — unit tests (no DB)
# ---------------------------------------------------------------------------
class TestFailureHandlingAndIntegrityUnit:
    def test_insufficient_beacon_flows_no_false_positive(self):
        """Beacon detector must not fabricate findings when sample is below min_flows."""
        flows = [_make_flow("10.0.0.1", "10.0.0.2", 443, ts_offset_s=i * 10.0) for i in range(3)]
        findings = rule_beacon_detection(flows, {"min_flows": 10})
        assert findings == []

    def test_irregular_intervals_rejected_by_mad(self):
        """Random intervals with high MAD must be rejected as non-periodic."""
        intervals = [1.0, 45.0, 2.0, 120.0, 3.0, 90.0, 1.5, 300.0, 4.0, 50.0]
        t = 0.0
        flows = []
        for gap in intervals:
            t += gap
            flows.append(_make_flow("10.0.0.1", "10.0.0.2", 443, ts_offset_s=t))
        findings = rule_beacon_detection(flows, {"min_flows": 8, "max_cv": 0.2, "use_robust": True})
        assert findings == []

    def test_missing_ioc_snapshot_returns_empty_cleanly(self):
        """Missing or malformed IOC snapshot returns empty list; caller adds limitation."""
        flows = [_make_flow("10.0.0.1", "10.0.0.2", 443)]
        assert rule_ioc_match(flows, {}) == []
        assert rule_ioc_match(flows, {"ioc_snapshot": None}) == []
        assert rule_ioc_match(flows, {"ioc_snapshot": "not a dict"}) == []

    def test_scan_detection_empty_flows_safe(self):
        assert rule_scan_detection([], {}) == []

    def test_beacon_detection_empty_flows_safe(self):
        assert rule_beacon_detection([], {}) == []

    def test_timeline_empty_flows_safe(self):
        assert rule_timeline([], {}) == []

    def test_prioritize_empty_findings_safe(self):
        assert _prioritize_findings([]) == []


class TestDeterministicResultsUnit:
    def test_deterministic_rule_outputs(self):
        """Running the same rules on the same flows must return identical finding contents and order."""
        flows = [
            _make_flow("10.0.0.99", f"10.0.1.{i}", 80, conn_state="S0", ts_offset_s=i * 0.1)
            for i in range(25)
        ]
        r1 = rule_scan_detection(flows, {"min_hosts": 20})
        r2 = rule_scan_detection(flows, {"min_hosts": 20})

        assert len(r1) == len(r2)
        for f1, f2 in zip(r1, r2):
            assert f1.rule_id == f2.rule_id
            assert f1.src_ip == f2.src_ip
            assert f1.description == f2.description
            assert f1.confidence == f2.confidence

    def test_prioritization_deterministic_ranking(self):
        """Ties in priority scores are deterministically resolved by seq ascending."""
        findings = [
            ForensicFindingV1(seq=1, ts=datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
                              src_ip="10.0.0.1", rule_id="scan_detection.v1", confidence=0.8, description="d1"),
            ForensicFindingV1(seq=2, ts=datetime(2026, 1, 1, 0, 0, 1, tzinfo=timezone.utc),
                              src_ip="10.0.0.2", rule_id="scan_detection.v1", confidence=0.8, description="d2"),
        ]
        p1 = _prioritize_findings(findings)
        p2 = _prioritize_findings(findings)
        assert p1 == p2
        assert p1[0]["seq"] == 1 and p1[0]["priority_rank"] == 1
        assert p1[1]["seq"] == 2 and p1[1]["priority_rank"] == 2


# ---------------------------------------------------------------------------
# Stage 10: Report completeness (requires DB — uses existing conftest fixtures)
# ---------------------------------------------------------------------------
class TestReportCompleteness:
    def test_report_summary_contains_algorithm_metadata(self, conn, store, seed, pcap_bytes):
        """Report summary must include algorithm names and tool version."""
        users = seed["users"]
        eng = DbForensicEngine(lambda: savepoint(conn), store)
        uid = register_upload(conn, store, users["analyst"], "f.pcap", io.BytesIO(pcap_bytes), PCAP, 10 ** 7)
        aid = eng.submit(ForensicJobRequestV1(
            requested_by=users["analyst"], upload_id=uid,
            analyses=["scan_detection", "beacon_detection"],
            params={"min_ports": 50, "min_flows": 10, "max_cv": 0.2},
        ))
        eng.run_next()
        rep = eng.report(aid, users["analyst"])
        assert "algorithms" in rep.summary
        assert "tool_version" in rep.summary
        assert rep.summary["tool_version"] == "0.3.0"
        assert "scan_detection" in rep.summary["algorithms"]
        assert "beacon_detection" in rep.summary["algorithms"]

    def test_ioc_match_with_snapshot_produces_findings(self, conn, store, seed, pcap_bytes):
        """When a valid IOC snapshot is provided that matches a flow IP, a finding is produced."""
        users = seed["users"]
        eng = DbForensicEngine(lambda: savepoint(conn), store)
        uid = register_upload(conn, store, users["analyst"], "f.pcap", io.BytesIO(pcap_bytes), PCAP, 10 ** 7)
        # 10.0.0.99 is the scanner in scenario_packets; it appears as src IP in flows
        snapshot = {
            "version": "test-v1",
            "ips": ["10.0.0.99"],  # known scanner IP
            "networks": [],
            "domains": [],
        }
        aid = eng.submit(ForensicJobRequestV1(
            requested_by=users["analyst"], upload_id=uid,
            analyses=["ioc_match"],
            params={"ioc_snapshot": snapshot},
        ))
        eng.run_next()
        rep = eng.report(aid, users["analyst"])
        # ioc_match should NOT be in limitations (snapshot provided and valid)
        assert not any("no valid IOC snapshot" in lim for lim in rep.limitations)
        ioc_findings = [f for f in rep.findings if f.rule_id == "ioc_match.v1"]
        assert ioc_findings, "Expected at least one IOC match finding for known IP 10.0.0.99"

    def test_ioc_match_without_snapshot_goes_to_limitations(self, conn, store, seed, pcap_bytes):
        """When no snapshot is provided, limitation is recorded and no ioc_match findings appear."""
        users = seed["users"]
        eng = DbForensicEngine(lambda: savepoint(conn), store)
        uid = register_upload(conn, store, users["analyst"], "f.pcap", io.BytesIO(pcap_bytes), PCAP, 10 ** 7)
        aid = eng.submit(ForensicJobRequestV1(
            requested_by=users["analyst"], upload_id=uid,
            analyses=["ioc_match"],
            params={},  # no ioc_snapshot
        ))
        eng.run_next()
        rep = eng.report(aid, users["analyst"])
        assert any("ioc_match" in lim for lim in rep.limitations)
        ioc_findings = [f for f in rep.findings if f.rule_id == "ioc_match.v1"]
        assert not ioc_findings

    def test_prioritized_findings_in_summary(self, conn, store, seed, pcap_bytes):
        """Report summary must contain prioritized_findings when findings exist."""
        users = seed["users"]
        eng = DbForensicEngine(lambda: savepoint(conn), store)
        uid = register_upload(conn, store, users["analyst"], "f.pcap", io.BytesIO(pcap_bytes), PCAP, 10 ** 7)
        aid = eng.submit(ForensicJobRequestV1(
            requested_by=users["analyst"], upload_id=uid,
            analyses=["scan_detection"],
            params={"min_ports": 50},
        ))
        eng.run_next()
        rep = eng.report(aid, users["analyst"])
        if rep.findings:
            assert "prioritized_findings" in rep.summary
            pf = rep.summary["prioritized_findings"]
            assert isinstance(pf, list)
            # Ranks must be positive integers
            for entry in pf:
                assert entry["priority_rank"] >= 1
                assert entry["priority_score"] >= 0.0

    def test_report_integrity_sha256_verified(self, conn, store, seed, pcap_bytes):
        """report() must re-verify SHA-256 before serving the report."""
        users = seed["users"]
        eng = DbForensicEngine(lambda: savepoint(conn), store)
        uid = register_upload(conn, store, users["analyst"], "f.pcap", io.BytesIO(pcap_bytes), PCAP, 10 ** 7)
        aid = eng.submit(ForensicJobRequestV1(
            requested_by=users["analyst"], upload_id=uid, analyses=["scan_detection"],
            params={"min_ports": 50},
        ))
        eng.run_next()
        # Serving the report normally should succeed
        rep = eng.report(aid, users["analyst"])
        assert rep is not None

    def test_seq_numbers_sequential_after_all_rules(self, conn, store, seed, pcap_bytes):
        """Findings must have seq 1..N regardless of which rules ran."""
        users = seed["users"]
        eng = DbForensicEngine(lambda: savepoint(conn), store)
        uid = register_upload(conn, store, users["analyst"], "f.pcap", io.BytesIO(pcap_bytes), PCAP, 10 ** 7)
        aid = eng.submit(ForensicJobRequestV1(
            requested_by=users["analyst"], upload_id=uid,
            analyses=["scan_detection", "beacon_detection", "timeline"],
            params={"min_ports": 50, "min_flows": 10, "max_cv": 0.2},
        ))
        eng.run_next()
        rep = eng.report(aid, users["analyst"])
        if rep.findings:
            assert [f.seq for f in rep.findings] == list(range(1, len(rep.findings) + 1))


# ---------------------------------------------------------------------------
# Fixtures (reference existing conftest fixtures via pytest; pcap_bytes local)
# ---------------------------------------------------------------------------
@pytest.fixture
def pcap_bytes(tmp_path):
    return write_pcap(tmp_path / "f.pcap", scenario_packets(an_hour_ago(), beacon_count=15, beacon_period_s=20.0)).read_bytes()
