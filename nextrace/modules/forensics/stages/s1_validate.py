"""Stage 1 — Evidence validation (fail-closed).

Verifies the source object against its SHA-256 before anything reads it, copies it into the job's
scratch directory, checks the capture signature and that it parses at all. The upload path already
did this once at ``register_upload``; doing it again here is the chain-of-custody guarantee that the
bytes analysed are the bytes admitted.
"""
from __future__ import annotations

from nextrace.modules.forensics.context import ForensicContext
from nextrace.storage import pcap as pcapmod
from nextrace.storage.object_store import LocalObjectStore

PCAP_MAGICS = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


class EvidenceValidationStage:
    name = "evidence_validation"
    critical = True

    def __init__(self, store: LocalObjectStore):
        self.store = store

    def applies(self, ctx: ForensicContext) -> bool:
        return True

    def run(self, ctx: ForensicContext) -> None:
        if not self.store.verify(ctx.source_ref):
            raise RuntimeError("source object failed integrity verification")
        path = ctx.workdir / "source.pcap"
        self.store.copy_out(ctx.source_ref, path)
        with open(path, "rb") as fh:
            head = fh.read(4)
        if head in PCAP_MAGICS:
            fmt = "pcap"
        elif head == PCAPNG_MAGIC:
            fmt = "pcapng"
        else:
            raise RuntimeError("source object is not a pcap/pcapng capture")
        info = pcapmod.scan(path)
        ctx.source_path = path
        ctx.stats.update({"source_format": fmt, "source_bytes": ctx.source_ref.size_bytes, "source_packets": info.packet_count,
                          "capture_first_ts": info.ts_first.isoformat() if info.packet_count else None,
                          "capture_last_ts": info.ts_last.isoformat() if info.packet_count else None})
        ctx.algorithms["evidence_validation"] = "sha256_verify+signature+parse_v3"
