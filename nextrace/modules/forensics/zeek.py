"""Zeek adapter (owner: Person 3).

Zeek is an *enrichment*, never the baseline: the P4 parser + ``FlowAssembler`` always produce the flow
table, and Zeek (when installed) adds what header-only flow assembly cannot give a DFIR analyst:

* ``conn.log`` UIDs and Community IDs that tie every other log line to one connection (stage 6),
* ``dns.log`` / ``ssl.log`` / ``http.log`` names so domain IOCs can be matched (stage 3),
* ``files.log`` hashes (``frameworks/files/hash-all-files``) for hash IOCs (stage 3),
* ``notice.log`` ``Scan::*`` notices from Zeek's own scan policy, the reference logic for stage 4.

The runner shells out to the ``zeek`` binary found on ``PATH`` (the forensics container ships it) and
reads the JSON logs it writes. Nothing here touches the database or the object store.
"""
from __future__ import annotations

import bisect
import json
import logging
import shutil
import subprocess
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from nextrace.contracts.v1 import FlowRecordV1

log = logging.getLogger(__name__)

PROTO_NUM = {"tcp": 6, "udp": 17, "icmp": 1, "icmp6": 58, "sctp": 132}
LOGS = ("conn", "dns", "ssl", "http", "files", "notice", "weird")
HASH_FIELDS = ("md5", "sha1", "sha256")
UID_MATCH_TOLERANCE_S = 1.0


@dataclass
class ZeekBundle:
    """Parsed Zeek logs for one capture. Lists keep the file order; ``by_uid`` indexes conn.log."""

    conn: list[dict[str, Any]] = field(default_factory=list)
    dns: list[dict[str, Any]] = field(default_factory=list)
    ssl: list[dict[str, Any]] = field(default_factory=list)
    http: list[dict[str, Any]] = field(default_factory=list)
    files: list[dict[str, Any]] = field(default_factory=list)
    notice: list[dict[str, Any]] = field(default_factory=list)
    weird: list[dict[str, Any]] = field(default_factory=list)
    zeek_version: str | None = None

    @property
    def by_uid(self) -> dict[str, dict[str, Any]]:
        return {r["uid"]: r for r in self.conn if r.get("uid")}

    def counts(self) -> dict[str, int]:
        return {name: len(getattr(self, name)) for name in LOGS}

    def scan_notices(self) -> list[dict[str, Any]]:
        return [n for n in self.notice if str(n.get("note", "")).startswith("Scan::")]


# -- log parsing (JSON lines, or TSV with a #fields header) --------------------------------------
def _iter_records(path: Path) -> Iterator[dict[str, Any]]:
    fields: list[str] | None = None
    types: list[str] | None = None
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line:
                continue
            if line.startswith("{"):
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    log.debug("zeek: skipping malformed json line in %s", path.name)
                continue
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#types"):
                types = line.split("\t")[1:]
                continue
            if line.startswith("#") or fields is None:
                continue
            vals = line.split("\t")
            rec: dict[str, Any] = {}
            for i, name in enumerate(fields):
                if i >= len(vals) or vals[i] in ("-", "(empty)"):
                    continue
                t = types[i] if types and i < len(types) else "string"
                rec[name] = _coerce(vals[i], t)
            yield rec


def _coerce(v: str, t: str) -> Any:
    try:
        if t in ("time", "interval", "double"):
            return float(v)
        if t in ("count", "int", "port"):
            return int(v)
        if t == "bool":
            return v == "T"
        if t.startswith(("set[", "vector[")):
            return v.split(",")
    except ValueError:
        pass
    return v


def parse_zeek_dir(directory: Path) -> ZeekBundle:
    bundle = ZeekBundle()
    for name in LOGS:
        p = directory / f"{name}.log"
        if p.exists():
            getattr(bundle, name).extend(_iter_records(p))
    return bundle


# -- runner --------------------------------------------------------------------------------------
class ZeekRunner:
    """Runs ``zeek -C -r <pcap>`` in a scratch directory with JSON logging and returns the parsed logs."""

    def __init__(self, binary: str = "zeek", scripts: str = "", timeout_s: int = 900):
        self.binary = binary
        self.scripts = [s for s in scripts.split() if s]
        self.timeout_s = timeout_s

    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    def version(self) -> str | None:
        try:
            out = subprocess.run([self.binary, "--version"], capture_output=True, text=True, timeout=30, check=False)
            return out.stdout.strip().split()[-1] if out.returncode == 0 and out.stdout.strip() else None
        except (OSError, subprocess.SubprocessError):
            return None

    def run(self, pcap: Path, out_dir: Path) -> ZeekBundle:
        out_dir.mkdir(parents=True, exist_ok=True)
        cmd = [self.binary, "-C", "-r", str(pcap), "LogAscii::use_json=T", *self.scripts]
        proc = subprocess.run(cmd, cwd=out_dir, capture_output=True, text=True, timeout=self.timeout_s, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"zeek exited {proc.returncode}: {proc.stderr.strip()[:300]}")
        bundle = parse_zeek_dir(out_dir)
        bundle.zeek_version = self.version()
        return bundle


# -- mapping into the shared contracts ------------------------------------------------------------
def _ts(v: Any) -> datetime:
    return datetime.fromtimestamp(float(v), tz=timezone.utc)


def conn_to_flow(rec: dict[str, Any]) -> FlowRecordV1 | None:
    """Map one conn.log record to ``FlowRecordV1`` (used when the caller has Zeek logs but no pcap)."""
    try:
        ts = _ts(rec["ts"])
        dur = float(rec.get("duration") or 0.0)
        proto = PROTO_NUM.get(str(rec.get("proto", "")).lower())
        if proto is None:
            return None
        return FlowRecordV1(
            ts_start=ts, ts_end=ts + timedelta(seconds=dur), community_id=rec.get("community_id"),
            src_ip=rec["id.orig_h"], src_port=rec.get("id.orig_p"), dst_ip=rec["id.resp_h"], dst_port=rec.get("id.resp_p"),
            proto=proto, service=(rec.get("service") or None), duration_ms=int(dur * 1000),
            orig_bytes=int(rec.get("orig_ip_bytes") or rec.get("orig_bytes") or 0), resp_bytes=int(rec.get("resp_ip_bytes") or rec.get("resp_bytes") or 0),
            orig_pkts=int(rec.get("orig_pkts") or 0), resp_pkts=int(rec.get("resp_pkts") or 0),
            conn_state=rec.get("conn_state"), history=rec.get("history") or None)
    except (KeyError, ValueError, TypeError) as e:
        log.debug("zeek: conn record skipped: %s", e)
        return None


def attach_uids(flows: list[FlowRecordV1], bundle: ZeekBundle) -> dict[int, str]:
    """Match P4 flows to Zeek conn UIDs by 5-tuple and nearest start time (within 1 s)."""
    index: dict[tuple[str, int | None, str, int | None, int], tuple[list[float], list[str]]] = defaultdict(lambda: ([], []))
    for r in bundle.conn:
        proto = PROTO_NUM.get(str(r.get("proto", "")).lower())
        if proto is None or "uid" not in r:
            continue
        key = (str(r.get("id.orig_h")), r.get("id.orig_p"), str(r.get("id.resp_h")), r.get("id.resp_p"), proto)
        times, uids = index[key]
        pos = bisect.bisect(times, float(r["ts"]))
        times.insert(pos, float(r["ts"]))
        uids.insert(pos, str(r["uid"]))
    out: dict[int, str] = {}
    for i, f in enumerate(flows):
        for key in ((str(f.src_ip), f.src_port, str(f.dst_ip), f.dst_port, f.proto), (str(f.dst_ip), f.dst_port, str(f.src_ip), f.src_port, f.proto)):
            entry = index.get(key)
            if not entry:
                continue
            times, uids = entry
            t = f.ts_start.timestamp()
            pos = bisect.bisect_left(times, t)
            best: tuple[float, str] | None = None
            for j in (pos - 1, pos):
                if 0 <= j < len(times):
                    d = abs(times[j] - t)
                    if d <= UID_MATCH_TOLERANCE_S and (best is None or d < best[0]):
                        best = (d, uids[j])
            if best:
                out[i] = best[1]
                break
    return out


def names_from_bundle(bundle: ZeekBundle) -> dict[str, set[str]]:
    """ip -> set of names observed for it (TLS SNI, HTTP Host, DNS answers). Lower-cased, no trailing dot."""
    names: dict[str, set[str]] = defaultdict(set)

    def norm(n: Any) -> str | None:
        s = str(n).strip().lower().rstrip(".")
        return s or None

    for r in bundle.ssl:
        n = norm(r.get("server_name")) if r.get("server_name") else None
        if n and r.get("id.resp_h"):
            names[str(r["id.resp_h"])].add(n)
    for r in bundle.http:
        n = norm(r.get("host")) if r.get("host") else None
        if n and r.get("id.resp_h"):
            names[str(r["id.resp_h"])].add(n)
    for r in bundle.dns:
        q = norm(r.get("query")) if r.get("query") else None
        if not q:
            continue
        for a in r.get("answers") or []:
            a_s = str(a).strip()
            if a_s and (a_s[0].isdigit() or ":" in a_s):
                names[a_s].add(q)
    return dict(names)


def hashes_from_bundle(bundle: ZeekBundle) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for r in bundle.files:
        meta = {"uid": (r.get("conn_uids") or [None])[0] if isinstance(r.get("conn_uids"), list) else r.get("conn_uids"),
                "ts": r.get("ts"), "tx_hosts": r.get("tx_hosts"), "rx_hosts": r.get("rx_hosts"),
                "mime_type": r.get("mime_type"), "filename": r.get("filename")}
        for h in HASH_FIELDS:
            if r.get(h):
                out[str(r[h]).lower()] = meta
    return out
