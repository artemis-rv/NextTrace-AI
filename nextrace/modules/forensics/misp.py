"""MISP threat-intelligence adapter (owner: Person 3).

Design: analyses never call MISP. A periodic *sync* (forensics worker, or ``scripts/forensics_worker.py
--misp-sync``) pulls ``to_ids`` attributes through ``/attributes/restSearch`` into a versioned local
**IOC snapshot** (JSON). The snapshot is content-addressed in the object store and registered in the
``objects`` table (IR-002), so a report can name exactly which intelligence it was matched against.
Stage 3 matches flows against the snapshot; stage 8 uses the per-indicator MISP context (event,
threat level, tags, sightings) to prioritise.

Only the standard library is used for HTTP so the worker container stays small.
"""
from __future__ import annotations

import json
import logging
import os
import ssl
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

SNAPSHOT_FORMAT = "nextrace-ioc-snapshot/2"
IP_TYPES = ("ip-src", "ip-dst", "ip-src|port", "ip-dst|port", "domain|ip")
DOMAIN_TYPES = ("domain", "hostname", "domain|ip", "hostname|port")
HASH_TYPES = ("md5", "sha1", "sha256", "filename|md5", "filename|sha1", "filename|sha256")
ATTRIBUTE_TYPES = sorted(set(IP_TYPES) | set(DOMAIN_TYPES) | set(HASH_TYPES))


@dataclass
class IocContext:
    """What MISP knows about one indicator; carried into findings and prioritisation."""

    event_id: str | None = None
    event_info: str | None = None
    threat_level_id: int | None = None  # MISP: 1 high, 2 medium, 3 low, 4 undefined
    tags: list[str] = field(default_factory=list)
    to_ids: bool = True
    category: str | None = None
    type: str | None = None
    attribute_id: str | None = None
    sightings: int = 0

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class IocSnapshot:
    version: str
    generated_at: datetime
    source: str = "inline"
    ips: set[str] = field(default_factory=set)
    networks: list[Any] = field(default_factory=list)
    domains: set[str] = field(default_factory=set)
    hashes: set[str] = field(default_factory=set)
    context: dict[str, IocContext] = field(default_factory=dict)

    @property
    def empty(self) -> bool:
        return not (self.ips or self.networks or self.domains or self.hashes)

    def size(self) -> int:
        return len(self.ips) + len(self.networks) + len(self.domains) + len(self.hashes)

    def age_s(self, now: datetime | None = None) -> float:
        return ((now or datetime.now(timezone.utc)) - self.generated_at).total_seconds()

    def ip_match(self, ip: str) -> str | None:
        """Return the matching indicator (exact IP or CIDR) or None. O(1) + O(networks)."""
        if ip in self.ips:
            return ip
        try:
            addr = ip_address(ip)
        except ValueError:
            return None
        for net in self.networks:
            if addr in net:
                return str(net)
        return None

    def ctx(self, indicator: str) -> IocContext:
        return self.context.get(indicator, IocContext())

    # -- (de)serialisation ------------------------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {"format": SNAPSHOT_FORMAT, "version": self.version, "generated_at": self.generated_at.isoformat(), "source": self.source,
                "ips": sorted(self.ips), "networks": sorted(str(n) for n in self.networks), "domains": sorted(self.domains),
                "hashes": sorted(self.hashes), "context": {k: v.as_dict() for k, v in sorted(self.context.items())}}

    @classmethod
    def from_dict(cls, d: dict[str, Any], source: str | None = None) -> "IocSnapshot":
        gen = d.get("generated_at")
        generated = datetime.fromisoformat(gen) if isinstance(gen, str) else datetime.now(timezone.utc)
        if generated.tzinfo is None:
            generated = generated.replace(tzinfo=timezone.utc)
        snap = cls(version=str(d.get("version", "unknown")), generated_at=generated, source=source or str(d.get("source", "inline")))
        for raw in d.get("ips", []) or []:
            try:
                snap.ips.add(str(ip_address(str(raw).strip())))
            except ValueError:
                log.warning("ioc snapshot: invalid ip %r", raw)
        for raw in d.get("networks", []) or []:
            try:
                snap.networks.append(ip_network(str(raw).strip(), strict=False))
            except ValueError:
                log.warning("ioc snapshot: invalid network %r", raw)
        for raw in d.get("domains", []) or []:
            s = str(raw).strip().lower().rstrip(".")
            if s:
                snap.domains.add(s)
        for raw in d.get("hashes", []) or []:
            s = str(raw).strip().lower()
            if s:
                snap.hashes.add(s)
        for k, v in (d.get("context") or {}).items():
            if isinstance(v, dict):
                snap.context[str(k)] = IocContext(**{f: v.get(f, getattr(IocContext(), f)) for f in IocContext.__dataclass_fields__})
        return snap


# -- MISP REST client ----------------------------------------------------------------------------
class MispClient:
    def __init__(self, url: str, key: str, verify_ssl: bool = True, timeout_s: int = 120):
        self.url = url.rstrip("/")
        self.key = key
        self.timeout_s = timeout_s
        self._ssl = ssl.create_default_context()
        if not verify_ssl:
            self._ssl.check_hostname = False
            self._ssl.verify_mode = ssl.CERT_NONE

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        req = urllib.request.Request(f"{self.url}{path}", data=json.dumps(body).encode(), method="POST",
                                     headers={"Authorization": self.key, "Accept": "application/json", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s, context=self._ssl) as resp:
                return json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"MISP {path} -> HTTP {e.code}") from e
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
            raise RuntimeError(f"MISP {path} failed: {type(e).__name__}") from e

    def iter_attributes(self, last: str = "90d", page_size: int = 5000, limit: int = 200_000) -> Any:
        """Yield to_ids attributes (with event context and tags) page by page."""
        page, seen = 1, 0
        while seen < limit:
            data = self._post("/attributes/restSearch", {
                "returnFormat": "json", "type": ATTRIBUTE_TYPES, "to_ids": 1, "deleted": 0, "last": last,
                "includeContext": 1, "includeEventTags": 1, "includeSightings": 1, "page": page, "limit": page_size})
            attrs = (data.get("response") or {}).get("Attribute") or []
            if not attrs:
                return
            for a in attrs:
                seen += 1
                yield a
                if seen >= limit:
                    return
            if len(attrs) < page_size:
                return
            page += 1

    def add_sighting(self, value: str, source: str = "nextrace-forensics") -> None:
        self._post("/sightings/add", {"values": [value], "source": source, "type": "0"})


def attribute_to_indicators(attr: dict[str, Any]) -> list[tuple[str, str]]:
    """Split one MISP attribute into (kind, value) indicators; kind in {ip, network, domain, hash}."""
    t = str(attr.get("type", ""))
    v = str(attr.get("value", "")).strip()
    out: list[tuple[str, str]] = []
    parts = v.split("|", 1)
    if t in ("ip-src|port", "ip-dst|port"):
        v = parts[0]
    if t in ("domain|ip",):
        if len(parts) == 2:
            out.append(("domain", parts[0].lower().rstrip(".")))
            v = parts[1]
        else:
            return [("domain", v.lower().rstrip("."))]
    if t in ("hostname|port",):
        return [("domain", parts[0].lower().rstrip("."))]
    if t in IP_TYPES:
        out.append(("network" if "/" in v else "ip", v))
    elif t in DOMAIN_TYPES:
        out.append(("domain", v.lower().rstrip(".")))
    elif t in HASH_TYPES:
        out.append(("hash", (parts[1] if "|" in t and len(parts) == 2 else v).lower()))
    return out


def snapshot_from_attributes(attrs: Any, version: str | None = None, generated_at: datetime | None = None) -> IocSnapshot:
    now = generated_at or datetime.now(timezone.utc)
    snap = IocSnapshot(version=version or now.strftime("misp-%Y%m%dT%H%M%SZ"), generated_at=now, source="misp")
    raw: dict[str, list[str]] = {"ips": [], "networks": [], "domains": [], "hashes": []}
    for a in attrs:
        ev = a.get("Event") or {}
        tags = [t.get("name") for t in (a.get("Tag") or []) + (a.get("EventTag") or []) if isinstance(t, dict) and t.get("name")]
        ctx = IocContext(event_id=str(ev.get("id") or a.get("event_id") or "") or None, event_info=ev.get("info"),
                         threat_level_id=int(ev["threat_level_id"]) if str(ev.get("threat_level_id", "")).isdigit() else None,
                         tags=sorted(set(tags)), to_ids=bool(a.get("to_ids", True)), category=a.get("category"), type=a.get("type"),
                         attribute_id=str(a.get("id")) if a.get("id") is not None else None,
                         sightings=len(a.get("Sighting") or []) if isinstance(a.get("Sighting"), list) else int(a.get("sighting_count") or 0))
        for kind, value in attribute_to_indicators(a):
            raw[{"ip": "ips", "network": "networks", "domain": "domains", "hash": "hashes"}[kind]].append(value)
            prev = snap.context.get(value)
            if prev is None or (ctx.threat_level_id or 9) < (prev.threat_level_id or 9):
                snap.context[value] = ctx
    parsed = IocSnapshot.from_dict({**raw, "version": snap.version, "generated_at": now.isoformat(), "source": "misp"})
    parsed.context = {k: v for k, v in snap.context.items() if k in parsed.ips or k in parsed.domains or k in parsed.hashes
                      or any(k == str(n) for n in parsed.networks)}
    return parsed


# -- snapshot persistence ------------------------------------------------------------------------
def write_snapshot(snap: IocSnapshot, path: Path) -> bytes:
    data = json.dumps(snap.to_dict(), separators=(",", ":"), sort_keys=True).encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)
    return data


def read_snapshot(path: Path) -> IocSnapshot | None:
    if not path.exists():
        return None
    try:
        return IocSnapshot.from_dict(json.loads(path.read_text(encoding="utf-8")), source="misp-cache")
    except (OSError, ValueError, TypeError) as e:
        log.warning("ioc snapshot cache unreadable: %s", e)
        return None


def sync_snapshot(client: MispClient, cache_path: Path, *, last: str = "90d", page_size: int = 5000, limit: int = 200_000,
                  store: Any = None, conn: Any = None) -> tuple[IocSnapshot, str | None]:
    """Pull from MISP, write the local cache, and (when a store/conn are given) content-address and register it.

    Returns (snapshot, object sha256 hex or None). Database registration goes through the shared
    ``investigations.register_object`` so the snapshot shows up as a normal ``artifact`` object.
    """
    snap = snapshot_from_attributes(client.iter_attributes(last=last, page_size=page_size, limit=limit))
    data = write_snapshot(snap, cache_path)
    sha_hex: str | None = None
    if store is not None:
        ref = store.put_bytes(data, "artifact")
        sha_hex = ref.hex
        if conn is not None:
            from nextrace.services import investigations  # local import: this module stays DB-free otherwise

            investigations.register_object(conn, ref, "artifact", "application/json")
    log.info("misp sync: %d indicators (version=%s, sha256=%s)", snap.size(), snap.version, sha_hex)
    return snap, sha_hex
