"""Forensic job engine implementing contracts.ports.ForensicEngine (owner: Person 3).

The engine owns *lifecycle and persistence* only: validated uploads, authorised job submission, the
queue (``forensic_analyses`` rows claimed with ``FOR UPDATE SKIP LOCKED``), findings and report rows,
custody/audit events, and the authorised link into investigations. The analysis itself is a
``ForensicPipeline`` of replaceable stages (see ``stages/`` and ``docs/person3/FORENSICS_PIPELINE.md``):

  1 evidence validation · 2 PCAP processing (P4 parser + FlowAssembler, Zeek enrichment) ·
  3 IOC matching (MISP snapshot) · 4 scan detection (TRW + Zeek notices) · 5 beacon detection
  (median+MAD CV) · 6 timeline (stable ordering + UID correlation) · 7 prioritisation (MISP context) ·
  8 report (JSON final, Markdown TEMPLATE).

Database wiring: the same ``conn_factory`` and ``LocalObjectStore`` the main pipeline uses are injected
by ``nextrace.core.composition.build_context``; the worker container calls that too, so the forensics
track talks to the same PostgreSQL schema (``uploads``, ``objects``, ``forensic_analyses``,
``forensic_findings``, ``audit_log``, ``investigation_links``) without any private tables.
"""
from __future__ import annotations

import json
import logging
import tempfile
from pathlib import Path
from typing import Any, BinaryIO, Callable, ContextManager
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.engine import Connection

from nextrace.contracts.errors import ContractViolation, Forbidden, NotFound, PayloadTooLarge
from nextrace.contracts.forensics import ForensicJobRequestV1, ForensicJobStatusV1, ForensicReportV1
from nextrace.modules.forensics.context import TOOL, TOOL_VERSION, ForensicContext
from nextrace.modules.forensics.pipeline import ForensicPipeline, default_pipeline
from nextrace.modules.forensics.settings import ForensicSettings, get_forensic_settings
from nextrace.modules.forensics.stages.s1_validate import PCAP_MAGICS, PCAPNG_MAGIC
from nextrace.services import audit, investigations
from nextrace.services.security import safe_filename
from nextrace.storage import pcap as pcapmod
from nextrace.storage.object_store import LocalObjectStore, ObjectRef

log = logging.getLogger(__name__)
ConnFactory = Callable[[], ContextManager[Connection]]
PipelineFactory = Callable[[LocalObjectStore, ForensicSettings, Callable[[str], ObjectRef | None]], ForensicPipeline]

__all__ = ["DbForensicEngine", "register_upload", "TOOL", "TOOL_VERSION"]


# -- Stage 1 (upload side): validated, size-bounded, signature-checked upload ----------------------
def register_upload(conn: Connection, store: LocalObjectStore, user_id: UUID, filename: str, stream: BinaryIO,
                    declared_media_type: str, max_bytes: int, investigation_id: UUID | None = None) -> UUID:
    """OWASP file-upload rules: signature over extension, size cap while streaming, stored under its hash."""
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
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > max_bytes:
                tmp.close()
                Path(tmp.name).unlink(missing_ok=True)
                raise PayloadTooLarge("upload exceeds the configured limit")
            tmp.write(chunk)
        path = Path(tmp.name)
    try:
        info = pcapmod.scan(path)  # rejects files that do not parse at all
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


def lookup_object(conn: Connection, sha_hex: str) -> ObjectRef | None:
    """Resolve a content address to a live object (used for IOC snapshots referenced by sha256, IR-002)."""
    try:
        raw = bytes.fromhex(sha_hex)
    except ValueError:
        return None
    r = conn.execute(text("SELECT size_bytes, storage_path FROM objects WHERE sha256 = :h AND deleted_at IS NULL"), {"h": raw}).first()
    return None if r is None else ObjectRef(raw, int(r.size_bytes), r.storage_path)


# -- Engine ---------------------------------------------------------------------------------------
class DbForensicEngine:
    def __init__(self, conn_factory: ConnFactory, store: LocalObjectStore, settings: ForensicSettings | None = None,
                 pipeline_factory: PipelineFactory | None = None, packet_budget: int | None = None, flow_budget: int | None = None):
        self.conn_factory = conn_factory
        self.store = store
        self.settings = settings or get_forensic_settings()
        if packet_budget or flow_budget:  # backwards-compatible overrides
            self.settings = self.settings.model_copy(update={k: v for k, v in (("packet_budget", packet_budget), ("flow_budget", flow_budget)) if v})
        self.pipeline_factory: PipelineFactory = pipeline_factory or (lambda store, settings, resolve: default_pipeline(store, settings, resolve))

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
                return self._run(conn, dict(row))
            except Exception as e:  # noqa: BLE001 - record the failure, never leave the row 'running'
                conn.execute(text("UPDATE forensic_analyses SET status = 'failed', completed_at = now(), error = :e WHERE analysis_id = :a"),
                             {"e": f"{type(e).__name__}: {str(e)[:500]}", "a": aid})
                audit.record(conn, "forensics.fail", object_type="forensic_analysis", object_id=aid, details={"error": type(e).__name__})
                return self.status(aid, conn)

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
        aid = row["analysis_id"]
        params = row["params"] if isinstance(row["params"], dict) else json.loads(row["params"])
        ref, src_hex = self._source_ref(conn, row)
        pipeline = self.pipeline_factory(self.store, self.settings, lambda sha: lookup_object(conn, sha))
        with tempfile.TemporaryDirectory(prefix="nextrace-forensics-") as td:
            ctx = ForensicContext(analysis_id=aid, requested_by=row["requested_by"], investigation_id=row["investigation_id"],
                                  analyses=list(params.get("analyses", [])), params=dict(params.get("params", {})), workdir=Path(td),
                                  source_ref=ref, source_sha256=src_hex)
            pipeline.run(ctx)

        # persistence (same transaction as the queue claim: a crash here leaves the row to be re-run)
        if ctx.findings:
            conn.execute(text(
                "INSERT INTO forensic_findings (analysis_id, seq, ts, src_ip, dst_ip, technique_id, description, confidence) "
                "VALUES (:a, :seq, :ts, CAST(:s AS inet), CAST(:d AS inet), :t, :desc, :c)"),
                [{"a": aid, "seq": e.finding.seq, "ts": e.finding.ts, "s": str(e.finding.src_ip) if e.finding.src_ip else None,
                  "d": str(e.finding.dst_ip) if e.finding.dst_ip else None, "t": e.finding.technique_id, "desc": e.finding.description, "c": e.finding.confidence}
                 for e in ctx.findings])
        for aref, kind, media in ctx.artifact_refs:
            investigations.register_object(conn, aref, kind, media)
        assert ctx.report_ref is not None, "report stage must produce a report"
        investigations.register_object(conn, ctx.report_ref, "report", "application/json")
        conn.execute(text("UPDATE forensic_analyses SET status = 'completed', completed_at = now(), result_sha256 = :r, summary = CAST(:s AS jsonb) WHERE analysis_id = :a"),
                     {"r": ctx.report_ref.sha256, "s": json.dumps(ctx.report_summary, default=str), "a": aid})
        if row["upload_id"] is not None:
            conn.execute(text("UPDATE uploads SET status = 'processed' WHERE upload_id = :u"), {"u": row["upload_id"]})
        audit.record(conn, "forensics.complete", object_type="forensic_analysis", object_id=aid,
                     details={"findings": len(ctx.findings), "report": ctx.report_ref.hex, "stages": pipeline.names, "zeek": ctx.stats.get("zeek"),
                              "ioc_snapshot": (ctx.stats.get("ioc_snapshot") or {}).get("version")})
        return self.status(aid, conn)

    def status(self, analysis_id: UUID, conn: Connection | None = None) -> ForensicJobStatusV1:
        def _q(c: Connection) -> ForensicJobStatusV1:
            r = c.execute(text(
                "SELECT a.status, a.started_at, a.completed_at, a.error, encode(a.result_sha256,'hex') AS res, "
                "(SELECT count(*) FROM forensic_findings f WHERE f.analysis_id = a.analysis_id) AS n "
                "FROM forensic_analyses a WHERE a.analysis_id = :a"), {"a": analysis_id}).mappings().first()
            if r is None:
                raise NotFound("analysis not found")
            return ForensicJobStatusV1(analysis_id=analysis_id, status=r["status"], started_at=r["started_at"], completed_at=r["completed_at"],
                                       progress=1.0 if r["status"] in ("completed", "failed") else 0.0, error=r["error"], finding_count=int(r["n"]), result_sha256=r["res"])
        if conn is not None:
            return _q(conn)
        with self.conn_factory() as c:
            return _q(c)

    def report(self, analysis_id: UUID, actor_id: UUID) -> ForensicReportV1:
        with self.conn_factory() as conn:
            r = conn.execute(text(
                "SELECT a.requested_by, a.investigation_id, a.status, o.sha256, o.size_bytes, o.storage_path "
                "FROM forensic_analyses a LEFT JOIN objects o ON o.sha256 = a.result_sha256 WHERE a.analysis_id = :a"), {"a": analysis_id}).first()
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
            if not conn.execute(text("SELECT 1 FROM forensic_findings WHERE finding_id = :f"), {"f": finding_id}).scalar():
                raise NotFound("finding not found")
            investigations.link_object(conn, investigation_id, "forensic_finding", finding_id, actor_id, note)
            audit.record(conn, "forensics.link", object_type="forensic_finding", object_id=finding_id, actor_id=actor_id, details={"investigation_id": str(investigation_id)})

    # -- intelligence sync (called by the worker on a timer) ----------------------------------------
    def sync_misp(self) -> dict[str, Any] | None:
        """Pull the MISP snapshot into the local cache and the object store; registered in the shared DB."""
        s = self.settings
        if not s.misp_url or s.misp_key is None:
            return None
        from nextrace.modules.forensics.misp import MispClient, sync_snapshot

        client = MispClient(s.misp_url, s.misp_key.get_secret_value(), s.misp_verify_ssl, s.misp_timeout_s)
        with self.conn_factory() as conn:
            snap, sha = sync_snapshot(client, s.misp_snapshot_path, last=s.misp_last, page_size=s.misp_page_size, limit=s.misp_attribute_limit, store=self.store, conn=conn)
            audit.record(conn, "forensics.misp_sync", object_type="ioc_snapshot", details={"version": snap.version, "indicators": snap.size(), "sha256": sha})
        return {"version": snap.version, "indicators": snap.size(), "sha256": sha}
