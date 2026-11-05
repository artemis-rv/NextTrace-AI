# P3 Integration Requests

**Owner:** Person 3
**Branch:** feature/p3-forensics
**Document Purpose:** Track all changes that require integration-owner approval before implementation.

Do NOT implement any item in this file without explicit integration-owner approval.

---

## IR-001 — Authorized Export API Endpoint

**Status:** Pending approval
**Priority:** Medium
**Requested:** 2026-10-30

### Description
Add a new API endpoint `GET /v1/forensics/{analysis_id}/export` that allows authorized users
(dfir/admin role, with full_pcap grant if the export contains packet data) to download the
forensic report and flow export artifact.

### Proposed Changes (DO NOT implement without approval)
- `nextrace/api/app.py`: Add route handler `GET /v1/forensics/{analysis_id}/export`
- The handler must call `investigations.require_access(conn, actor, investigation_id, "full_pcap")` before serving any PCAP-derived content.
- The response must stream from `store.open(ref)` with Content-Disposition: attachment.
- Custody event must be recorded via `services.audit.record` on every download.

### Required Approvals
- Integration owner (API surface change)
- No contract change required (uses existing `ForensicReportV1`)

### Alternative (no integration change)
The report JSON is already accessible via the existing `GET /v1/forensics/{id}/report` endpoint
for authorized users. The export artifact (gzip flow CSV) is stored in the object store and
accessible to admins via internal tooling. P3 marks this as an enhancement, not a blocker.

---

## IR-002 — IOC Snapshot Storage in Object Store

**Status:** Informational (no code change required from integration)
**Priority:** Low
**Requested:** 2026-10-30

### Description
The IOC matching implementation (Stage 3) accepts IOC snapshots as a `dict` passed via
`params["ioc_snapshot"]`. For production use, a persistent IOC snapshot should be stored in
the content-addressed object store with the existing `artifact` kind, referenced by SHA-256.

### Proposed Extension (integration approval needed only if contract change required)
- Store the IOC snapshot as `kind=artifact` in the object store.
- Pass `params["ioc_snapshot_sha256"]` instead of an inline dict.
- The engine would load and verify the snapshot by SHA-256 before running.
- No contract model change needed: `params` is already `dict[str, Any]`.
- No migration needed: `params` stored as JSONB in `forensic_analyses`.

### No action required until integration owner approves this workflow.

---

## IR-003 — DNS Query / SNI Domain Metadata in Flow Contract (FlowRecordV1)

**Status:** Pending approval
**Priority:** High (Required for complete L7 Domain IOC Matching)
**Requested:** 2026-10-30
**Target Owners:** Person 1 (Contracts), Person 4 (Capture & Flow Assembly)

### Description
Currently, `FlowRecordV1` (in `nextrace/contracts/v1.py`) only includes:
```python
service: str | None = Field(default=None, pattern=r"^[a-z0-9_,.-]{1,32}$")
```
This field stores protocol identifiers (e.g., `"dns"`, `"http"`, `"ssl"`), bounded to 32 characters. It does not store Fully Qualified Domain Names (FQDNs), which frequently exceed 32 characters.

As a consequence, domain IOC matching against flow records cannot be performed on standard PCAP flow extractions without validated DNS/SNI metadata. P3 currently skips domain matching when `dns_metadata` is absent and records an explicit report limitation.

### Proposed Contract Extension
In `nextrace/contracts/v1.py`:
```python
# Optional L7 domain indicator captured during TLS ClientHello SNI or DNS query resolution
domain: str | None = Field(default=None, max_length=253)
```
Or alternatively, provide an auxiliary `DnsRecordV1` event contract assembled during capture ingestion.

### Current P3 Workaround
P3 performs IOC matching strictly on validated L3/L4 indicators (exact IP hash sets and CIDR subnets). When an IOC snapshot contains `domains`, P3 checks for validated DNS metadata in `params["dns_metadata"]`. If unavailable, P3 explicitly records a report limitation:
`"ioc_match: domain IOC matching was not performed (flow records lack validated DNS/SNI metadata; see IR-003)"`

---

## IR-004 — Finding Priority Field in Contract

**Status:** Pending approval
**Priority:** Low
**Requested:** 2026-10-30

### Description
The current `ForensicFindingV1` contract has no explicit `priority` or `severity` field. The
P3-local prioritization (Stage 7) attaches priority to `ForensicReportV1.summary["prioritized_findings"]`
rather than modifying the finding contract, to avoid requiring this approval for the initial
implementation.

### Proposed Field (requires integration-owner approval + module-owner approval)
```python
# In nextrace/contracts/forensics.py — ForensicFindingV1
priority: int | None = Field(default=None, ge=1, le=5)
```

This would allow findings to be served pre-sorted by priority from the API.

### Current workaround
Priority information is stored in `ForensicReportV1.summary["prioritized_findings"]` as a list
of `{seq, priority_score, priority_rank}` dicts. No contract modification is needed.

---

*No items in this document are implemented in shared contracts. All require approval before coding.*

## IR-002 — status update (2026-11-02)

**Status:** Implemented on the P3 side, no integration change needed.
`misp.sync_snapshot` stores the IOC snapshot as `kind=artifact` (content-addressed) and registers it through
`investigations.register_object`; stage 3 accepts `params["ioc_snapshot_sha256"]` and verifies the object before use.

## IR-003 — domain metadata: resolved without a contract change (2026-11-02)

Domain IOC matching now uses names observed by Zeek (`ssl.log` SNI, `http.log` Host, `dns.log` answers) attached
in stage 2, or caller-supplied `params["dns_metadata"]`. No change to `FlowRecordV1` is requested any more.

## IR-004 — Forensics worker container and audit action names

**Status:** Informational (no code change required from integration)
**Requested:** 2026-11-02

- New deployable: `docker/forensics/Dockerfile` + `docker-compose.forensics.yml` + `scripts/forensics_worker.py`. The worker
  uses the shared `Settings` (database URL, object-store root) and `core.composition.default_conn_factory`; it adds no tables.
- New `audit_log` action strings emitted by P3: `forensics.misp_sync` (object_type `ioc_snapshot`). Existing actions unchanged.
- `forensics.complete` details now include `stages`, `zeek` status and the IOC snapshot version.
- Request: if the platform publishes an allow-list of audit actions, add `forensics.misp_sync`.

## IR-005 — Optional `AnalysisKind` for hypothesis validation

**Status:** Pending approval (non-blocking)
**Requested:** 2026-11-03

Stage 7 (hypothesis validation) runs by default whenever detections exist, using the existing finding
contract (`rule_id = "hypothesis.v1"`, confidence = posterior). Callers can switch it off with
`params.hypothesis_validation = false` today. For explicit opt-in from the API, add
`"hypothesis_validation"` to `AnalysisKind` in `nextrace/contracts/forensics.py` (central contracts owner).
No schema change: hypothesis records live in `forensic_analyses.summary` and the report object; the
evidence graph is a normal `artifact` object.
