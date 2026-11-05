"""Person 3 forensics pipeline v3: stage, adapter and end-to-end pipeline tests that need no database.

Covers: Zeek log parsing and UID attachment, MISP snapshot building/sync (fake client, no network),
stage 1 integrity, stage 2 budgets + Zeek enrichment, stage 3 IP/CIDR/domain/hash matching, stage 4 TRW
+ Zeek notices, stage 5 robust-CV beaconing, stage 6 stable ordering + UID correlation, stage 7 MISP-aware
prioritisation, stage 8 report + TEMPLATE artifact, and pipeline failure isolation.
Database lifecycle (submit/run_next/report/link) stays in tests/test_forensics.py.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from nextrace.contracts.forensics import ForensicFindingV1, ForensicReportV1
from nextrace.contracts.v1 import FlowRecordV1
from nextrace.modules.forensics import misp as mispmod
from nextrace.modules.forensics import zeek as zeekmod
from nextrace.modules.forensics.context import ForensicContext
from nextrace.modules.forensics.pipeline import ForensicPipeline, default_pipeline
from nextrace.modules.forensics.settings import ForensicSettings
from nextrace.modules.forensics.hypothesis_kb import verbal_lr
from nextrace.modules.forensics.stages import (BeaconDetectionStage, EvidenceValidationStage, HypothesisValidationStage, IocMatchingStage, PcapProcessingStage,
                                               PrioritizationStage, ReportStage, ScanDetectionStage, TimelineStage)
from nextrace.modules.forensics.stages.s2_pcap import flows_from_pcap
from nextrace.modules.forensics.stages.s4_scan import trw_decisions
from nextrace.modules.forensics.stages.s5_beacon import robust_stats
from nextrace.storage.object_store import LocalObjectStore
from tests.backend_helpers import an_hour_ago, scenario_packets, write_pcap

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)
SNAPSHOT = {"version": "t1", "generated_at": datetime.now(timezone.utc).isoformat(), "ips": ["203.0.113.5"], "networks": ["198.51.100.0/24"],
            "domains": ["c2.example.net"], "hashes": ["d41d8cd98f00b204e9800998ecf8427e"],
            "context": {"203.0.113.5": {"event_id": "42", "event_info": "APT beacon infra", "threat_level_id": 1, "tags": ["tlp:amber", "kill-chain:command-and-control"], "sightings": 3},
                        "198.51.100.0/24": {"event_id": "7", "threat_level_id": 3, "tags": ["osint"]}}}


# ---------------------------------------------------------------------------------------------- helpers
def flow(src: str, dst: str, dport: int, proto: int = 6, t: float = 0.0, state: str | None = "SF", obytes: int = 300, resp_pkts: int = 3) -> FlowRecordV1:
    ts = BASE + timedelta(seconds=t)
    return FlowRecordV1(ts_start=ts, ts_end=ts + timedelta(milliseconds=100), src_ip=src, src_port=40000 + int(t) % 20000, dst_ip=dst, dst_port=dport,
                        proto=proto, orig_bytes=obytes, resp_bytes=200 if resp_pkts else 0, orig_pkts=3, resp_pkts=resp_pkts, conn_state=state)


def make_ctx(store: LocalObjectStore, tmp: Path, flows: list[FlowRecordV1] | None = None, analyses: list[str] | None = None, params: dict | None = None,
             source: bytes | None = None) -> ForensicContext:
    ref = store.put_bytes(source if source is not None else b"placeholder", "upload")
    wd = tmp / f"wd-{uuid.uuid4().hex[:8]}"
    wd.mkdir()
    ctx = ForensicContext(analysis_id=uuid.uuid4(), requested_by=uuid.uuid4(), investigation_id=None,
                          analyses=analyses or ["ioc_match", "scan_detection", "beacon_detection", "timeline", "flow_reconstruction"],
                          params=params or {}, workdir=wd, source_ref=ref, source_sha256=ref.hex)
    ctx.flows = list(flows or [])
    return ctx


def zeek_bundle_for(flows: list[FlowRecordV1], notices: bool = True) -> zeekmod.ZeekBundle:
    """A Zeek log set consistent with the given flows: one conn per flow, an SNI for the beacon host, a scan notice."""
    b = zeekmod.ZeekBundle(zeek_version="test")
    for i, f in enumerate(flows):
        b.conn.append({"ts": f.ts_start.timestamp(), "uid": f"C{i:06d}", "id.orig_h": str(f.src_ip), "id.orig_p": f.src_port, "id.resp_h": str(f.dst_ip),
                       "id.resp_p": f.dst_port, "proto": {6: "tcp", 17: "udp"}.get(f.proto, "icmp"), "duration": 0.1, "orig_pkts": f.orig_pkts,
                       "resp_pkts": f.resp_pkts, "orig_ip_bytes": f.orig_bytes, "resp_ip_bytes": f.resp_bytes, "conn_state": f.conn_state,
                       "community_id": "1:LQU9qZlK+B5F3KDmev6m5PMibrg="})
        if str(f.dst_ip) == "203.0.113.5" and not b.ssl:
            b.ssl.append({"ts": f.ts_start.timestamp(), "uid": f"C{i:06d}", "id.resp_h": "203.0.113.5", "server_name": "C2.Example.NET."})
    b.dns.append({"ts": flows[0].ts_start.timestamp() if flows else 0, "uid": "Cdns", "query": "c2.example.net", "answers": ["203.0.113.5", "cname.example.net"]})
    b.files.append({"ts": flows[0].ts_start.timestamp() if flows else 0, "conn_uids": ["C000001"], "tx_hosts": ["10.0.1.10"], "rx_hosts": ["10.0.0.1"],
                    "md5": "D41D8CD98F00B204E9800998ECF8427E", "mime_type": "application/x-dosexec", "filename": "update.exe"})
    if notices:
        b.notice.append({"ts": flows[0].ts_start.timestamp() + 48 if flows else 0, "note": "Scan::Port_Scan", "src": "10.0.0.99", "msg": "10.0.0.99 scanned at least 15 unique ports of host 10.0.1.20 in 0m1s"})
    return b


class FakeZeek:
    """Stands in for ZeekRunner: `run` returns a bundle derived from the flows the stage just produced."""

    def __init__(self, fail: bool = False, missing: bool = False):
        self.fail, self.missing = fail, missing
        self.calls = 0

    def available(self) -> bool:
        return not self.missing

    def run(self, pcap: Path, out_dir: Path) -> zeekmod.ZeekBundle:
        self.calls += 1
        if self.fail:
            raise RuntimeError("zeek exploded")
        flows, _ = flows_from_pcap(pcap, uuid.uuid4())
        return zeek_bundle_for(flows)


@pytest.fixture
def store(tmp_path) -> LocalObjectStore:
    return LocalObjectStore(tmp_path / "objects")


@pytest.fixture
def pcap_path(tmp_path) -> Path:
    return write_pcap(tmp_path / "scenario.pcap", scenario_packets(an_hour_ago(), beacon_count=15, beacon_period_s=20.0))


@pytest.fixture
def scenario_flows(pcap_path) -> list[FlowRecordV1]:
    flows, _ = flows_from_pcap(pcap_path, uuid.uuid4())
    return flows


# ---------------------------------------------------------------------------------------------- zeek adapter
class TestZeekAdapter:
    def test_parse_json_and_tsv_logs(self, tmp_path):
        d = tmp_path / "zeek"
        d.mkdir()
        (d / "conn.log").write_text('{"ts":1700000000.5,"uid":"C1","id.orig_h":"10.0.0.1","id.orig_p":1234,"id.resp_h":"10.0.0.2","id.resp_p":80,"proto":"tcp","duration":1.5,"conn_state":"SF"}\nnot json\n')
        (d / "dns.log").write_text("#separator \\x09\n#fields\tts\tuid\tquery\tanswers\n#types\ttime\tstring\tstring\tvector[string]\n1700000001.0\tC2\texample.org\t93.184.216.34,93.184.216.35\n")
        b = zeekmod.parse_zeek_dir(d)
        assert len(b.conn) == 1 and b.by_uid["C1"]["id.resp_p"] == 80
        assert b.dns[0]["answers"] == ["93.184.216.34", "93.184.216.35"] and b.dns[0]["ts"] == 1700000001.0
        f = zeekmod.conn_to_flow(b.conn[0])
        assert f is not None and f.proto == 6 and f.duration_ms == 1500 and f.conn_state == "SF"
        assert zeekmod.conn_to_flow({"ts": 1, "proto": "weird"}) is None

    def test_attach_uids_names_and_hashes(self, scenario_flows):
        b = zeek_bundle_for(scenario_flows)
        uids = zeekmod.attach_uids(scenario_flows, b)
        assert len(uids) == len(scenario_flows) and uids[0] == "C000000"
        # a conn more than 1 s away does not match
        late = zeekmod.ZeekBundle(conn=[dict(b.conn[0], ts=b.conn[0]["ts"] + 5, uid="LATE")])
        assert zeekmod.attach_uids(scenario_flows[:1], late) == {}
        names = zeekmod.names_from_bundle(b)
        assert names["203.0.113.5"] == {"c2.example.net"}
        assert "cname.example.net" not in names
        hashes = zeekmod.hashes_from_bundle(b)
        assert hashes["d41d8cd98f00b204e9800998ecf8427e"]["uid"] == "C000001"

    def test_runner_unavailable_when_binary_missing(self):
        r = zeekmod.ZeekRunner(binary="definitely-not-zeek-xyz")
        assert not r.available() and r.version() is None


# ---------------------------------------------------------------------------------------------- misp adapter
class TestMispAdapter:
    def test_attribute_splitting(self):
        a2i = mispmod.attribute_to_indicators
        assert a2i({"type": "ip-dst", "value": "1.2.3.4"}) == [("ip", "1.2.3.4")]
        assert a2i({"type": "ip-src", "value": "10.0.0.0/8"}) == [("network", "10.0.0.0/8")]
        assert a2i({"type": "ip-dst|port", "value": "1.2.3.4|443"}) == [("ip", "1.2.3.4")]
        assert a2i({"type": "domain|ip", "value": "Evil.COM.|5.6.7.8"}) == [("domain", "evil.com"), ("ip", "5.6.7.8")]
        assert a2i({"type": "filename|sha256", "value": "a.exe|" + "A" * 64}) == [("hash", "a" * 64)]
        assert a2i({"type": "hostname|port", "value": "h.example|22"}) == [("domain", "h.example")]
        assert a2i({"type": "comment", "value": "x"}) == []

    def test_snapshot_from_attributes_keeps_highest_threat_context(self):
        attrs = [{"id": 1, "type": "ip-dst", "value": "1.2.3.4", "to_ids": True, "Event": {"id": "10", "info": "low", "threat_level_id": "3"}, "Tag": [{"name": "osint"}]},
                 {"id": 2, "type": "ip-dst", "value": "1.2.3.4", "to_ids": True, "Event": {"id": "11", "info": "high", "threat_level_id": "1"}, "EventTag": [{"name": "tlp:red"}], "Sighting": [{}, {}]},
                 {"id": 3, "type": "domain", "value": "bad.example", "Event": {"id": "12"}}, {"id": 4, "type": "ip-dst", "value": "not an ip"}]
        snap = mispmod.snapshot_from_attributes(attrs, version="v-test")
        assert snap.ips == {"1.2.3.4"} and snap.domains == {"bad.example"} and snap.size() == 2
        c = snap.ctx("1.2.3.4")
        assert c.event_id == "11" and c.threat_level_id == 1 and c.tags == ["tlp:red"] and c.sightings == 2
        rt = mispmod.IocSnapshot.from_dict(json.loads(json.dumps(snap.to_dict())))
        assert rt.ips == snap.ips and rt.ctx("1.2.3.4").event_info == "high" and rt.version == "v-test"

    def test_sync_snapshot_with_fake_client_writes_cache_and_store(self, tmp_path, store):
        class Client:
            def iter_attributes(self, **kw):
                yield {"type": "ip-dst", "value": "9.9.9.9", "Event": {"id": "1", "threat_level_id": "2"}}
                yield {"type": "sha256", "value": "f" * 64}

        cache = tmp_path / "cache" / "snap.json"
        snap, sha = mispmod.sync_snapshot(Client(), cache, store=store)  # type: ignore[arg-type]
        assert snap.ips == {"9.9.9.9"} and snap.hashes == {"f" * 64} and sha and len(sha) == 64
        again = mispmod.read_snapshot(cache)
        assert again is not None and again.ips == {"9.9.9.9"} and again.source == "misp-cache"
        assert mispmod.read_snapshot(tmp_path / "missing.json") is None

    def test_client_reports_http_failures_as_runtime_error(self):
        c = mispmod.MispClient("https://127.0.0.1:9", "k", verify_ssl=False, timeout_s=1)
        with pytest.raises(RuntimeError):
            list(c.iter_attributes())


# ---------------------------------------------------------------------------------------------- stages 1-2
class TestEvidenceAndPcap:
    def test_stage1_rejects_non_capture_and_tampering(self, store, tmp_path, pcap_path):
        ctx = make_ctx(store, tmp_path, source=b"\x00\x01\x02\x03not a capture")
        with pytest.raises(RuntimeError, match="not a pcap"):
            EvidenceValidationStage(store).run(ctx)
        ctx2 = make_ctx(store, tmp_path, source=pcap_path.read_bytes())
        EvidenceValidationStage(store).run(ctx2)
        assert ctx2.source_path and ctx2.stats["source_format"] == "pcap" and ctx2.stats["source_packets"] > 100
        # tamper with the stored bytes: verification fails closed
        stored = Path(store._abs(ctx2.source_ref.storage_path))
        stored.chmod(0o644)  # the store keeps objects read-only
        stored.write_bytes(b"\xd4\xc3\xb2\xa1tampered")
        with pytest.raises(RuntimeError, match="integrity"):
            EvidenceValidationStage(store).run(ctx2)

    def test_stage2_budgets_and_zeek_enrichment(self, store, tmp_path, pcap_path):
        flows, st = flows_from_pcap(pcap_path, uuid.uuid4(), budget_packets=50)
        assert st["truncated_at_packet_budget"] == 1 and st["packets"] == 50 and st["truncated_at_budget"] == 1
        flows, st = flows_from_pcap(pcap_path, uuid.uuid4(), budget_flows=10)
        assert len(flows) == 10 and st["truncated_at_flow_budget"] == 1
        flows, st = flows_from_pcap(pcap_path, uuid.uuid4())
        assert st["truncated_at_budget"] == 0 and flows == sorted(flows, key=lambda f: f.ts_start)

        ctx = make_ctx(store, tmp_path, source=pcap_path.read_bytes())
        EvidenceValidationStage(store).run(ctx)
        fz = FakeZeek()
        PcapProcessingStage(5_000_000, 500_000, zeek=fz).run(ctx)
        assert fz.calls == 1 and ctx.stats["zeek"] == "ok" and ctx.stats["flows_with_uid"] == len(ctx.flows) > 50
        assert ctx.names["203.0.113.5"] == {"c2.example.net"} and ctx.hashes

    def test_stage2_degrades_without_zeek(self, store, tmp_path, pcap_path):
        for runner, status in ((None, "disabled"), (FakeZeek(missing=True), "unavailable"), (FakeZeek(fail=True), "failed")):
            ctx = make_ctx(store, tmp_path, source=pcap_path.read_bytes())
            EvidenceValidationStage(store).run(ctx)
            PcapProcessingStage(5_000_000, 500_000, zeek=runner).run(ctx)
            assert ctx.stats["zeek"] == status and ctx.flows and not ctx.flow_uids and any("zeek" in lim for lim in ctx.limitations)
        ctx = make_ctx(store, tmp_path, source=pcap_path.read_bytes())
        EvidenceValidationStage(store).run(ctx)
        with pytest.raises(RuntimeError, match="required"):
            PcapProcessingStage(5_000_000, 500_000, zeek=FakeZeek(missing=True), zeek_required=True).run(ctx)


# ---------------------------------------------------------------------------------------------- stage 3
class TestIocMatching:
    def test_ip_cidr_domain_and_hash_matches_with_misp_context(self, store, tmp_path, scenario_flows):
        ctx = make_ctx(store, tmp_path, scenario_flows, params={"ioc_snapshot": SNAPSHOT})
        ctx.flows.append(flow("10.0.0.4", "198.51.100.77", 8080, t=10))
        ctx.zeek = zeek_bundle_for(ctx.flows)
        ctx.flow_uids = zeekmod.attach_uids(ctx.flows, ctx.zeek)
        ctx.names, ctx.hashes = zeekmod.names_from_bundle(ctx.zeek), zeekmod.hashes_from_bundle(ctx.zeek)
        IocMatchingStage().run(ctx)
        by_match = {e.context["match"]: e for e in ctx.findings}
        assert set(by_match) == {"exact", "cidr", "domain", "hash"} and ctx.stats["ioc_matches"] == {"ip": 2, "domain": 1, "hash": 1}
        exact = by_match["exact"]
        assert exact.indicators == ["203.0.113.5"] and exact.finding.confidence == 0.9 and exact.finding.technique_id == "T1071"
        assert "misp_event=42" in exact.finding.description and exact.uids and exact.finding.evidence_sha256 == ctx.source_sha256
        assert by_match["cidr"].finding.confidence == 0.75 and by_match["cidr"].context["misp"]["threat_level_id"] == 3
        assert by_match["hash"].finding.technique_id == "T1105" and by_match["hash"].uids == ["C000001"]
        assert ctx.stats["ioc_snapshot"]["version"] == "t1"

    def test_missing_stale_and_invalid_snapshots(self, store, tmp_path, scenario_flows):
        ctx = make_ctx(store, tmp_path, scenario_flows)
        IocMatchingStage(cache_path=tmp_path / "nope.json").run(ctx)
        assert not ctx.findings and ctx.algorithms["ioc_match"] == "unavailable" and any("no valid IOC snapshot" in l for l in ctx.limitations)
        old = dict(SNAPSHOT, generated_at=(datetime.now(timezone.utc) - timedelta(days=5)).isoformat(), ips=["203.0.113.5", "bad ip"], networks=["nonsense"])
        ctx = make_ctx(store, tmp_path, scenario_flows, params={"ioc_snapshot": old})
        IocMatchingStage(max_age_s=3600).run(ctx)
        assert len(ctx.findings) == 1 and any("stale" in l for l in ctx.limitations)
        assert any("domain IOC matching not performed" in l for l in ctx.limitations)  # domains present, no names
        ctx = make_ctx(store, tmp_path, scenario_flows, params={"ioc_snapshot": dict(SNAPSHOT, domains=[]), "dns_metadata": {"203.0.113.5": "x.c2.example.net"}})
        IocMatchingStage().run(ctx)
        assert ctx.stats["ioc_matches"]["domain"] == 0

    def test_snapshot_from_object_store_by_sha256(self, store, tmp_path, scenario_flows):
        ref = store.put_bytes(json.dumps(SNAPSHOT).encode(), "artifact")
        ctx = make_ctx(store, tmp_path, scenario_flows, params={"ioc_snapshot_sha256": ref.hex, "dns_metadata": {"203.0.113.5": "sub.c2.example.net"}})
        IocMatchingStage(store, lambda sha: ref if sha == ref.hex else None).run(ctx)
        assert ctx.stats["ioc_matches"] == {"ip": 1, "domain": 1, "hash": 0} and ctx.ioc is not None and ctx.ioc.source.startswith("object:")
        ctx = make_ctx(store, tmp_path, scenario_flows, params={"ioc_snapshot_sha256": "00" * 32})
        IocMatchingStage(store, lambda sha: None).run(ctx)
        assert not ctx.findings and any("missing" in l for l in ctx.limitations)


# ---------------------------------------------------------------------------------------------- stage 4
class TestScanDetection:
    def test_trw_decides_after_four_failed_first_contacts(self):
        fails = [(i, flow("10.0.0.9", "10.0.1.20", 1 + i, t=i, state="S0", resp_pkts=0)) for i in range(10)]
        n, failures, hit, walk = trw_decisions(fails, 0.8, 0.2, 0.01, 0.99)
        assert hit and failures == 4 and len(walk) == 4
        ok = [(i, flow("10.0.0.1", f"10.0.1.{i}", 80, t=i)) for i in range(30)]
        assert trw_decisions(ok, 0.8, 0.2, 0.01, 0.99)[2] is False
        # repeated contact to the same destination is not re-counted (retries are not scanning)
        retries = [(i, flow("10.0.0.2", "10.0.1.5", 445, t=i, state="REJ", resp_pkts=0)) for i in range(50)]
        assert trw_decisions(retries, 0.8, 0.2, 0.01, 0.99)[0] == 1
        # successes between failures reset the walk: 3 fails, 4 successes, 3 fails -> no decision
        mixed = [(i, flow("10.0.0.3", f"10.0.2.{i}", 22, t=i, state="S0" if i % 7 < 3 else "SF", resp_pkts=0 if i % 7 < 3 else 2)) for i in range(14)]
        assert trw_decisions(mixed, 0.8, 0.2, 0.01, 0.99)[2] is False

    def test_scenario_scan_detected_and_benign_hosts_not(self, store, tmp_path, scenario_flows):
        ctx = make_ctx(store, tmp_path, scenario_flows, params={"min_ports": 50})
        ScanDetectionStage().run(ctx)
        assert len(ctx.findings) == 1
        f = ctx.findings[0].finding
        assert str(f.src_ip) == "10.0.0.99" and f.technique_id == "T1046" and "port scan" in f.description and "TRW" in f.description
        assert ctx.findings[0].context["kind"] == "port scan" and 0.9 <= f.confidence <= 0.95
        # same capture, Zeek notice corroborates -> single finding, higher confidence
        ctx2 = make_ctx(store, tmp_path, scenario_flows)
        ctx2.zeek = zeek_bundle_for(scenario_flows)
        ctx2.flow_uids = zeekmod.attach_uids(ctx2.flows, ctx2.zeek)
        ScanDetectionStage().run(ctx2)
        assert len(ctx2.findings) == 1 and ctx2.findings[0].finding.confidence > f.confidence and "corroborated by Zeek" in ctx2.findings[0].finding.description
        assert ctx2.findings[0].uids

    def test_zeek_notice_alone_creates_finding(self, store, tmp_path):
        ctx = make_ctx(store, tmp_path, [flow("10.0.0.1", "10.0.1.1", 80)])
        ctx.zeek = zeekmod.ZeekBundle(notice=[{"ts": BASE.timestamp(), "note": "Scan::Address_Scan", "src": "10.0.0.50", "msg": "swept 25 hosts", "uid": "Cn"}])
        ScanDetectionStage().run(ctx)
        assert len(ctx.findings) == 1 and ctx.findings[0].context["trw"] is None and "host sweep" in ctx.findings[0].finding.description and ctx.findings[0].uids == ["Cn"]


# ---------------------------------------------------------------------------------------------- stage 5
class TestBeaconDetection:
    def test_robust_stats_resist_one_missed_beacon(self):
        gaps = [30.0] * 14 + [60.0]  # one missed check-in
        med, mad, cv = robust_stats(gaps)
        assert med == 30.0 and mad == 0.0 and cv == 0.0
        assert robust_stats([]) == (0.0, 0.0, 1.0) and robust_stats([0.0, 0.0])[2] == 1.0

    def test_periodic_flagged_irregular_not_and_ignore_ports(self, store, tmp_path):
        periodic = [flow("10.0.0.7", "203.0.113.5", 443, t=i * 30 + (0.5 if i % 3 else 0), obytes=120) for i in range(16)]
        periodic.insert(8, flow("10.0.0.7", "203.0.113.5", 443, t=8 * 30 + 15, obytes=120))  # one extra, gap outlier
        irregular = [flow("10.0.0.8", "203.0.113.9", 443, t=(i * i * 3.7) % 400) for i in range(16)]
        dns = [flow("10.0.0.9", "10.0.1.53", 53, proto=17, t=i * 10) for i in range(20)]
        ctx = make_ctx(store, tmp_path, periodic + irregular + dns)
        ctx.names = {"203.0.113.5": {"c2.example.net"}}
        BeaconDetectionStage().run(ctx)
        assert len(ctx.findings) == 1
        f = ctx.findings[0].finding
        assert str(f.dst_ip) == "203.0.113.5" and f.technique_id == "T1071" and "median+MAD" in f.description and "names=c2.example.net" in f.description
        assert 0.5 < f.confidence <= 0.95 and ctx.findings[0].context["flows"] == 17
        ctx = make_ctx(store, tmp_path, dns, params={"ignore_ports": []})
        BeaconDetectionStage().run(ctx)
        assert len(ctx.findings) == 1 and ctx.findings[0].context["dst_port"] == 53
        ctx = make_ctx(store, tmp_path, periodic, params={"use_robust": False, "max_cv": 0.9})
        BeaconDetectionStage().run(ctx)
        assert ctx.findings and "mean+pstdev" in ctx.findings[0].finding.description

    def test_size_regularity_raises_confidence(self, store, tmp_path):
        same = [flow("10.0.0.7", "203.0.113.5", 443, t=i * 30, obytes=100) for i in range(12)]
        varied = [flow("10.0.0.7", "203.0.113.6", 443, t=i * 30, obytes=100 * (i + 1)) for i in range(12)]
        ctx = make_ctx(store, tmp_path, same + varied)
        BeaconDetectionStage().run(ctx)
        conf = {str(e.finding.dst_ip): e.finding.confidence for e in ctx.findings}
        assert conf["203.0.113.5"] > conf["203.0.113.6"]


# ---------------------------------------------------------------------------------------------- stages 6-7
class TestTimelineAndPrioritization:
    def _detections(self, ctx: ForensicContext) -> None:
        ctx.flows = [flow("10.0.0.99", "10.0.1.20", p, t=p * 0.02, state="S0", resp_pkts=0) for p in range(1, 60)] + \
                    [flow("10.0.0.99", "203.0.113.5", 443, t=600 + i * 30) for i in range(12)] + [flow("10.0.0.1", "10.0.1.10", 80, t=5)]
        ctx.zeek = zeek_bundle_for(ctx.flows, notices=False)
        ctx.flow_uids = zeekmod.attach_uids(ctx.flows, ctx.zeek)
        ctx.names = zeekmod.names_from_bundle(ctx.zeek)
        ctx.params["ioc_snapshot"] = SNAPSHOT
        for st in (IocMatchingStage(), ScanDetectionStage(), BeaconDetectionStage()):
            st.run(ctx)

    def test_stable_ordering_and_correlation_rules(self, store, tmp_path):
        ctx = make_ctx(store, tmp_path)
        self._detections(ctx)
        assert {e.rule for e in ctx.findings} == {"ioc_match", "scan_detection", "beacon_detection"}
        ctx.zeek.notice.append({"ts": BASE.timestamp() + 1, "note": "Scan::Port_Scan", "src": "10.0.0.99", "msg": "zeek saw it too", "uid": "C000003"})
        ctx.zeek.weird.append({"ts": BASE.timestamp() + 1, "name": "bad_TCP_checksum", "id.orig_h": "10.0.0.1"})
        TimelineStage().run(ctx)
        rules = [e.context["rule"] for e in ctx.findings if e.rule == "timeline_correlation"]
        assert "R1_shared_uid" in rules and "R2_host_proximity" in rules and "R3_recon_then_beacon" in rules
        assert ctx.stats["timeline_events"] == 5 + 1 + 1  # five hosts first seen + one Zeek notice + one weird
        ctx.finalize_sequence()
        seqs = [e.finding.seq for e in ctx.findings]
        assert seqs == list(range(1, len(seqs) + 1)) and [e.finding.ts for e in ctx.findings] == sorted(e.finding.ts for e in ctx.findings)
        # determinism: same input twice -> identical descriptions in identical order
        ctx2 = make_ctx(store, tmp_path)
        self._detections(ctx2)
        ctx2.zeek.notice.append(ctx.zeek.notice[-1])
        ctx2.zeek.weird.append(ctx.zeek.weird[-1])
        TimelineStage().run(ctx2)
        ctx2.finalize_sequence()
        assert [e.finding.description for e in ctx.findings] == [e.finding.description for e in ctx2.findings]

    def test_prioritization_uses_misp_context_and_corroboration(self, store, tmp_path):
        ctx = make_ctx(store, tmp_path)
        self._detections(ctx)
        TimelineStage().run(ctx)
        PrioritizationStage().run(ctx)
        top = ctx.priority[0]
        by_seq = {e.finding.seq: e for e in ctx.findings}
        assert top["priority_rank"] == 1 and by_seq[top["seq"]].rule == "ioc_match" and "misp_threat_level=1" in " ".join(top["reasons"])
        assert any(r.startswith("corroborated:") for r in top["reasons"]) and any("tag=tlp:amber" in r for r in top["reasons"])
        ranks = [r["priority_rank"] for r in ctx.priority]
        assert ranks == sorted(ranks) and all(0 <= r["priority_score"] <= 1 for r in ctx.priority)
        rule_order = [by_seq[r["seq"]].rule for r in ctx.priority]
        assert rule_order.index("ioc_match") < rule_order.index("beacon_detection") < rule_order.index("timeline")
        # a low-threat osint-tagged CIDR match ranks below the exact high-threat match
        ctx.flows.append(flow("10.0.0.5", "198.51.100.9", 25, t=50))
        ctx.findings = [e for e in ctx.findings if e.rule != "timeline_correlation"]
        IocMatchingStage().run(ctx)
        PrioritizationStage().run(ctx)
        by_seq = {e.finding.seq: e for e in ctx.findings}
        scores: dict[str, float] = {}
        for r in ctx.priority:
            e = by_seq[r["seq"]]
            if e.indicators:
                scores.setdefault(e.indicators[0], r["priority_score"])
        assert scores["203.0.113.5"] > scores["198.51.100.0/24"]

    def test_dedup_keeps_best_per_rule_src_minute(self, store, tmp_path):
        ctx = make_ctx(store, tmp_path)
        for conf in (0.3, 0.9, 0.6):
            ctx.add(ForensicFindingV1(seq=1, ts=BASE, src_ip="10.0.0.1", rule_id="scan_detection.v1", description="x", confidence=conf))
        PrioritizationStage().run(ctx)
        assert len(ctx.priority) == 1 and ctx.priority[0]["priority_score"] == round(0.7 * 0.9, 4)


# ---------------------------------------------------------------------------------------------- stage 7
class TestHypothesisValidation:
    """Abductive hypotheses for missing evidence (Liu, Singhal & Wijesekera 2015) scored with visibility-aware Bayes."""

    @staticmethod
    def _by(ctx: ForensicContext) -> dict:
        return {(h["type"], h["host"], h["peer"]): h for h in ctx.stats["hypotheses"]}

    def test_verbal_scale_matches_enfsi_bands(self):
        assert verbal_lr(1.0) == "no support for either proposition"
        assert verbal_lr(5) == "weak support for the hypothesis" and verbal_lr(50) == "moderate support for the hypothesis"
        assert verbal_lr(500) == "moderately strong support for the hypothesis" and verbal_lr(5_000) == "strong support for the hypothesis"
        assert verbal_lr(50_000) == "very strong support for the hypothesis" and verbal_lr(2e6) == "extremely strong support for the hypothesis"
        assert verbal_lr(0.02) == "moderate support for the alternative"

    def test_scenario_supports_c2_abduces_initial_access_and_explains_gaps(self, store, tmp_path, scenario_flows):
        ctx = make_ctx(store, tmp_path, scenario_flows, params={"min_ports": 50, "ioc_snapshot": dict(SNAPSHOT, domains=[], hashes=[])})
        for st in (IocMatchingStage(), ScanDetectionStage(), BeaconDetectionStage(), HypothesisValidationStage(store)):
            st.run(ctx)
        hy = self._by(ctx)
        c2 = hy[("c2_channel", "10.0.0.7", "203.0.113.5")]
        assert c2["verdict"] == "supported" and c2["posterior"] > 0.9 and c2["origin"] == "anchored"
        assert {s["observable"] for s in c2["supporting"]} == {"beacon", "ioc_contact"} and "support for the hypothesis" in c2["verbal"]
        assert {g["gap"] for a in c2["absent"] for g in a["gaps"]} == {"no_domain_iocs", "no_file_hashes"}
        recon = hy[("internal_recon", "10.0.0.99", None)]
        assert recon["verdict"] == "plausible" and "authorised vulnerability scanner" in recon["alternatives"][0]
        # abduced cause: initial access to the beaconing host is predicted but predates the capture -> neutral, with a collection step
        ia = hy[("initial_access", "10.0.0.7", None)]
        assert ia["origin"] == "abduced_cause" and ia["verdict"] == "inconclusive" and ia["lr"] == 1.0
        assert ia["prior"] > 0.4 and ia["posterior"] == ia["prior"] and c2["id"] in ia["explains"]
        gap = ia["absent"][0]["gaps"][0]
        assert gap["gap"] == "outside_window" and "10.0.0.7" in gap["next_step"] and ia["next_steps"]
        # abduced C2 on the scanner: partly observable absence lowers it below its prior
        c2s = hy[("c2_channel", "10.0.0.99", None)]
        assert c2s["origin"] == "abduced_cause" and c2s["posterior"] < c2s["prior"] and c2s["verdict"] == "inconclusive"
        assert ctx.stats["host_compromise"]["10.0.0.7"] > 0.9
        # outputs: findings, support tags for stage 8, evidence-graph artifact
        hf = [e for e in ctx.findings if e.rule == "hypothesis"]
        assert len(hf) == len(ctx.stats["hypotheses"]) and all(e.finding.confidence == round(e.context["hypothesis"]["posterior"], 3) for e in hf)
        assert any(s["hid"] == c2["id"] for e in ctx.findings if e.rule == "beacon_detection" for s in e.context.get("supports", []))
        ref, kind, media = ctx.artifact_refs[-1]
        with store.open(ref) as fh:
            graph = json.loads(fh.read())
        assert graph["format"] == "nextrace-evidence-graph/1" and {n["type"] for n in graph["nodes"]} == {"evidence", "host", "hypothesis", "missing_evidence"}
        assert {"supports", "about", "explains", "predicts_missing"} <= {e["rel"] for e in graph["edges"]} and (kind, media) == ("artifact", "application/json")

    def test_absence_only_counts_when_the_sensor_could_see_it(self, store, tmp_path):
        flows = [flow("10.0.0.1", "10.0.1.10", 80, t=(i * i * 7) % 1200) for i in range(30)] + [flow("10.0.0.1", "10.0.1.10", 80, t=1200)]
        params = {"hypotheses": [{"type": "c2_channel", "host": "10.0.0.1"}, {"type": "c2_channel", "host": "10.9.9.9"}, {"type": "bogus", "host": "1.1.1.1"},
                                 {"type": "c2_channel", "host": "not-an-ip"}]}
        ctx = make_ctx(store, tmp_path, flows, params=params)
        ctx.algorithms.update({"beacon_detection": "x", "ioc_match": "y"})
        ctx.ioc = mispmod.IocSnapshot.from_dict(dict(SNAPSHOT, domains=[], hashes=[]))
        HypothesisValidationStage(store).run(ctx)
        hy = self._by(ctx)
        seen = hy[("c2_channel", "10.0.0.1", None)]
        assert seen["origin"] == "analyst" and seen["verdict"] == "refuted" and seen["lr"] < 0.5 and seen["mean_visibility"] >= 0.5
        unseen = hy[("c2_channel", "10.9.9.9", None)]
        assert unseen["verdict"] == "inconclusive" and unseen["lr"] == 1.0 and unseen["posterior"] == unseen["prior"]
        assert unseen["absent"][0]["gaps"][0]["gap"] == "host_not_visible"
        assert sum("malformed" in lim or "invalid address" in lim for lim in ctx.limitations) == 2
        # the same question when the beacon detector never ran: absence of beacons carries no weight
        ctx2 = make_ctx(store, tmp_path, flows, params={"hypotheses": [{"type": "c2_channel", "host": "10.0.0.1"}]})
        HypothesisValidationStage(store).run(ctx2)
        beacon = next(a for a in self._by(ctx2)[("c2_channel", "10.0.0.1", None)]["absent"] if a["observable"] == "beacon")
        assert beacon["visibility"] == 0.0 and beacon["gaps"][0]["gap"] == "detector_not_run"

    def test_lateral_movement_time_order_exfiltration_and_propagation(self, store, tmp_path):
        flows = [flow("10.0.0.7", "203.0.113.5", 443, t=i * 30, obytes=150) for i in range(12)]
        flows += [flow("10.0.0.7", "10.0.0.30", 3389, t=-1000)]                      # before any sign of compromise: out of order
        flows += [flow("10.0.0.7", "10.0.0.20", 445, t=700)]                          # after compromise: lateral movement
        flows += [flow("10.0.0.20", "198.51.100.7", 8443, t=800 + i * 30, obytes=90) for i in range(12)]  # target beacons afterwards
        flows += [flow("10.0.0.7", "203.0.113.5", 443, t=650, obytes=60_000_000)]     # bulk upload over the C2 peer
        ctx = make_ctx(store, tmp_path, flows, params={"ioc_snapshot": dict(SNAPSHOT, ips=["203.0.113.5"], networks=[], domains=[], hashes=[])})
        for st in (IocMatchingStage(), BeaconDetectionStage(), HypothesisValidationStage(store)):
            st.run(ctx)
        hy = self._by(ctx)
        lat = hy[("lateral_movement", "10.0.0.7", "10.0.0.20")]
        assert lat["verdict"] == "supported" and {s["observable"] for s in lat["supporting"]} == {"remote_service_conn", "peer_compromise_after"}
        early = hy[("lateral_movement", "10.0.0.7", "10.0.0.30")]
        assert early["time_order_violations"] and early["posterior"] < lat["posterior"] and early["verdict"] != "supported"
        assert lat["id"] in hy[("c2_channel", "10.0.0.20", "198.51.100.7")]["explained_by"]
        exfil = hy[("exfiltration", "10.0.0.7", "203.0.113.5")]
        assert exfil["technique"] == "T1041" and exfil["verdict"] in ("supported", "plausible")
        assert ctx.stats["host_compromise"]["10.0.0.20"] > 0.9

    def test_known_scanner_and_priority_bonus(self, store, tmp_path, scenario_flows):
        ctx = make_ctx(store, tmp_path, scenario_flows, params={"min_ports": 50, "known_scanners": ["10.0.0.99"], "ioc_snapshot": SNAPSHOT})
        for st in (IocMatchingStage(), ScanDetectionStage(), BeaconDetectionStage(), HypothesisValidationStage(store), PrioritizationStage()):
            st.run(ctx)
        recon = self._by(ctx)[("internal_recon", "10.0.0.99", None)]
        assert recon["lr"] < 1 and recon["verdict"] != "supported"
        by_seq = {e.finding.seq: e for e in ctx.findings}
        beacon_row = next(r for r in ctx.priority if by_seq[r["seq"]].rule == "beacon_detection")
        assert any(x.startswith("supports:H") for x in beacon_row["reasons"])
        assert any(by_seq[r["seq"]].rule == "hypothesis" for r in ctx.priority)

    def test_disabled_by_param(self, store, tmp_path, scenario_flows):
        ctx = make_ctx(store, tmp_path, scenario_flows, params={"hypothesis_validation": False})
        ctx.add(ForensicFindingV1(seq=1, ts=BASE, src_ip="10.0.0.1", rule_id="scan_detection.v1", description="x", confidence=0.9))
        assert not HypothesisValidationStage(store).applies(ctx)


# ---------------------------------------------------------------------------------------------- stage 9 + pipeline
class TestPipelineEndToEnd:
    def _settings(self, tmp_path) -> ForensicSettings:
        return ForensicSettings(work_root=tmp_path / "work", zeek_enabled=True, _env_file=None)  # type: ignore[call-arg]

    def test_default_pipeline_produces_report_and_template(self, store, tmp_path, pcap_path):
        fz = FakeZeek()
        pipe = default_pipeline(store, self._settings(tmp_path), None, zeek=fz)  # type: ignore[arg-type]
        assert pipe.names == ["evidence_validation", "pcap_processing", "flow_export", "ioc_match", "scan_detection", "beacon_detection", "timeline", "hypothesis_validation",
                              "prioritization", "report"]
        ctx = make_ctx(store, tmp_path, source=pcap_path.read_bytes(), params={"min_ports": 50, "ioc_snapshot": SNAPSHOT, "max_cv": 0.2, "min_flows": 10})
        pipe.run(ctx)
        assert ctx.report_ref is not None and store.verify(ctx.report_ref)
        with store.open(ctx.report_ref) as fh:
            rep = ForensicReportV1.model_validate_json(fh.read())
        rules = {f.rule_id for f in rep.findings}
        assert {"ioc_match.v1", "scan_detection.v1", "beacon_detection.v1", "timeline.v1", "timeline_correlation.v1"} <= rules
        assert [f.seq for f in rep.findings] == list(range(1, len(rep.findings) + 1)) and rep.findings == sorted(rep.findings, key=lambda f: f.ts)
        assert rep.summary["analysis_status"] == "complete" and rep.summary["zeek"] == "ok" and rep.summary["algorithms"]["scan_detection"].startswith("trw")
        assert rep.summary["prioritized_findings"][0]["priority_rank"] == 1
        assert set(rep.summary["stage_timings_ms"]) == set(pipe.names) - {"report"}  # the report stage snapshots stats before it finishes
        kinds = {(a.kind, a.media_type) for a in rep.artifacts}
        assert kinds == {("export", "application/gzip"), ("report", "text/markdown"), ("artifact", "application/json")} and all(a.derived_from_sha256 == rep.source_sha256 for a in rep.artifacts)
        md_ref = next(r for r, k, m in ctx.artifact_refs if m == "text/markdown")
        with store.open(md_ref) as fh:
            md = fh.read().decode()
        assert md.startswith("<!-- TEMPLATE") and "## 3. Prioritised findings" in md and "TODO" in md
        assert "## 5. Hypotheses and missing evidence" in md and "hypothesis.v1" in rules and rep.summary["hypotheses"] and rep.summary["evidence_ids"]
        assert any("TEMPLATE" in lim for lim in rep.limitations) and rep.summary["finding_evidence"]
        # MISP context travelled from the snapshot into the report text
        assert any("misp_event=42" in f.description for f in rep.findings if f.rule_id == "ioc_match.v1")

    def test_stage_isolation_and_critical_failures(self, store, tmp_path, pcap_path):
        class Boom:
            name, critical = "boom", False

            def applies(self, ctx):
                return True

            def run(self, ctx):
                raise ValueError("stage bug")

        class CriticalBoom(Boom):
            name, critical = "critical_boom", True

        base = [EvidenceValidationStage(store), PcapProcessingStage(10_000, 10_000, zeek=None)]
        ctx = make_ctx(store, tmp_path, source=pcap_path.read_bytes(), analyses=["scan_detection", "custom"], params={"min_ports": 50})
        ForensicPipeline(base + [Boom(), ScanDetectionStage(), ReportStage(store)]).run(ctx)
        assert ctx.report_ref and any("stage 'boom' failed: ValueError" in l for l in ctx.limitations) and any("'custom' is not implemented" in l for l in ctx.limitations)
        assert [e.rule for e in ctx.findings] == ["scan_detection"] and ctx.stats["stage_timings_ms"]["boom"] >= 0
        with pytest.raises(ValueError):
            ForensicPipeline(base + [CriticalBoom(), ReportStage(store)]).run(make_ctx(store, tmp_path, source=pcap_path.read_bytes()))

    def test_partial_analysis_is_labelled(self, store, tmp_path, pcap_path):
        pipe = ForensicPipeline([EvidenceValidationStage(store), PcapProcessingStage(100, 500_000, zeek=None), ReportStage(store, markdown_template=False)])
        ctx = make_ctx(store, tmp_path, source=pcap_path.read_bytes(), analyses=["timeline"])
        pipe.run(ctx)
        assert ctx.report_summary["analysis_status"] == "partial" and ctx.report_summary["is_partial_analysis"] and not ctx.artifacts
