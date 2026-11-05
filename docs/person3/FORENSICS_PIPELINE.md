# NEXTRACE forensics pipeline v3 — Zeek + MISP + hypothesis validation

**Owner:** Person 3 · **Branch:** `feature/p3-forensics` · **Updated:** 2026-11-02
**Code:** `nextrace/modules/forensics/` · **Tests:** `tests/test_forensics_stages.py` (no DB), `tests/test_forensics.py` (DB lifecycle)
**Deploy:** `docker/forensics/Dockerfile`, `docker-compose.forensics.yml`, `scripts/forensics_worker.py`

The forensics track analyses *historical* evidence (validated uploads, carved PCAP) and never touches
the live queues. It shares the platform database and object store with the main pipeline and reaches
investigations only through the authorised `investigations` service. v3 keeps every invariant of v2
and replaces the monolithic rule file with a stage pipeline built around two SOC/DFIR standards:
**Zeek** for connection-level ground truth and **MISP** for threat intelligence.

## 1. Layout

| Path | Role | Replace when… |
|---|---|---|
| `engine.py` | job lifecycle: uploads, queue (`FOR UPDATE SKIP LOCKED`), persistence, authz, audit, `sync_misp()` | the storage/authz model changes (rare) |
| `pipeline.py` | `ForensicPipeline` runner + `default_pipeline()` wiring; stage isolation and timings | you add/remove/reorder a stage |
| `context.py` | `ForensicContext` (flows, Zeek bundle, names, hashes, IOC snapshot, findings, artifacts, stats) and `FindingEntry` (finding + UIDs + indicators + MISP context) | a stage needs new shared state |
| `settings.py` | `ForensicSettings` — all `NEXTRACE_FORENSICS_*` knobs (budgets, Zeek, MISP, detector parameters) | a parameter must become configurable |
| `zeek.py` | `ZeekRunner` (subprocess), JSON/TSV log parser, `attach_uids`, `names_from_bundle`, `hashes_from_bundle`, `conn_to_flow` | Zeek log schema or invocation changes |
| `misp.py` | `MispClient` (stdlib HTTP), `IocSnapshot`/`IocContext`, `snapshot_from_attributes`, `sync_snapshot` (cache + object store + `objects` row) | another TI platform (OpenCTI, TAXII) is added: implement the same snapshot format |
| `stages/s1_validate.py` … `s9_report.py` | one file per stage | the algorithm changes |
| `hypothesis_kb.py` | stage 7 knowledge base: hypothesis templates, expected evidence with P(E\|H) / P(E\|¬H), evidence-gap explanations, ENFSI scale | likelihoods are re-estimated or a hypothesis type is added |

A stage is four members: `name`, `critical`, `applies(ctx)`, `run(ctx)`. Critical stages (1, 2, 9)
abort the job; any other stage's exception becomes one `limitations` line and the next stage runs.
Stage timings are in `summary.stage_timings_ms`.

## 2. Stages and algorithms

| # | Stage | Algorithm / tool | Source of truth |
|---|---|---|---|
| 1 | Evidence validation | SHA-256 verify (fail-closed) → copy to scratch → signature (pcap/pcapng) → parse scan. Upload side: OWASP file-upload rules in `register_upload`. | chain of custody |
| 2 | PCAP processing | **P4 parser + `FlowAssembler`** under packet/flow budgets (baseline, always). **Zeek** enrichment when present: `conn.log` UIDs attached to P4 flows by 5-tuple + nearest start (≤1 s), Community IDs, `dns/ssl/http` names, `files.log` hashes. Missing/failed Zeek ⇒ limitation, not failure (`zeek_required` flips that). | Zeek `base/` + `protocols/conn/community-id-logging`, `frameworks/files/hash-all-files` |
| 3 | IOC matching | Hash-set exact IP → CIDR membership → domain (exact or parent-domain) from Zeek names or `params.dns_metadata` → file hashes. Snapshot from `params.ioc_snapshot` (inline) → `params.ioc_snapshot_sha256` (object store, IR-002) → MISP cache. Stale snapshots are used and reported. | MISP `/attributes/restSearch` (`to_ids=1`, `includeContext`, `includeEventTags`, `includeSightings`) |
| 4 | Port scan detection | **Threshold Random Walk** (Jung, Paxson, Berger, Balakrishnan, IEEE S&P 2004) over each source's *first contacts*: failure ⇒ ×(1−θ₁)/(1−θ₀), success ⇒ ×θ₁/θ₀; decide at η₁ = β/α (scanner) or η₀ = (1−β)/(1−α) (benign, restart). Defaults θ₀=0.8, θ₁=0.2, α=0.01, β=0.99 ⇒ 4 consecutive failed first-contacts decide. Classification uses **Zeek scan-policy thresholds** (15 ports / 25 hosts / 5 min). Zeek `Scan::Port_Scan` / `Scan::Address_Scan` notices are ingested as findings and corroborate TRW hits (+0.1 confidence). | TRW paper; Zeek `misc/scan` (Zeek <6) / `zeek/ncsa/bro-simple-scan` package (Zeek 6+) |
| 5 | Beacon detection | Per (src, dst, dport, proto): inter-arrival **median + MAD**, `robust_cv = MAD/median ≤ max_cv`; arithmetic CV fallback (`use_robust=false`). Secondary **request-size dispersion** (RITA-style) folded into confidence. Protocol-periodic ports (53, 123, 5353, 1900, 137, 138) skipped unless overridden; `min_period_s` guards against bulk transfers. Zeek UIDs and observed names in the finding. | robust statistics; RITA/AC-Hunter beacon scoring |
| 6 | Timeline reconstruction | **Stable** sort on (event time, source rank, insertion order) over first-activity-per-host, Zeek notices and weird events ⇒ byte-identical timelines on re-run. Correlation rules: **R1** shared Zeek UID across rules, **R2** IOC + scan/beacon on the same host within `correlation_window_s`, **R3** scan → beacon from the same source within `sequence_window_s` (T1046 → T1071). Correlations are observations (confidence `null`) and mark both findings `corroborated_by`. | Zeek UID as the join key across logs |
| 7 | Hypothesis validation | **Abduction** over an attack-step knowledge base (`hypothesis_kb.py`) generates the hypotheses observed evidence implies, plus the *causes* that must exist but were not seen (initial access, C2) and any analyst hypotheses (`params.hypotheses`). **Bayesian likelihood ratios**: present evidence `(p/f)^(2c-1)`, absent evidence `(1 - v·p)/(1 - v·f)` with sensor **visibility** `v`; time-order acceptability check; noisy-OR compromise propagation across lateral hops. Output: `hypothesis.v1` findings (confidence = posterior), ENFSI verbal scale, missing-evidence gaps with next collection steps, evidence-graph JSON artifact. Full design in section 9. | Liu, Singhal & Wijesekera 2015 (abduction + anti-forensics DB) and 2016 (Bayesian evidence graphs); ENFSI 2015 |
| 8 | Finding prioritisation | `score = w(rule) × confidence × misp_factor + corroboration_bonus + hypothesis_bonus`, clipped to [0,1]. `misp_factor` from threat level (1→1.0 … 4→0.7), `to_ids`, sightings (log-scaled, ≤+15 %), tags (`tlp:*`, `kill-chain:*`, `osint`…). +0.05 per correlation rule (≤0.15), +0.05 per supported/plausible hypothesis the finding supports (≤0.10). Dedupe per (rule, src, dst, technique, minute). Table with reasons in `summary.prioritized_findings`. | MISP event context |
| 9 | Reporting | `ForensicReportV1` JSON (final; content-addressed, `kind=report`). Analyst-facing Markdown is a **TEMPLATE** (`render_markdown`): banner + 9 sections (including hypotheses and missing evidence) with `TODO` notes, stored as `text/markdown` artifact, flagged in `limitations`. | to be completed later |

Every detector is a heuristic with stated parameters. Weights, thresholds and θ/α/β are published
defaults, **RESEARCH REQUIRED** for this platform's data; they live in `ForensicSettings`, never in code.

## 3. Zeek integration

* The worker image is built from `zeek/zeek:lts`; the pipeline runs `zeek -C -r <pcap> LogAscii::use_json=T <scripts>` in the job's scratch directory and parses `conn/dns/ssl/http/files/notice/weird.log` (JSON lines, TSV accepted).
* `docker/forensics/nextrace.zeek` loads Community-ID logging, hash-all-files and (appended at build time) the scan policy: `misc/scan` where bundled (Zeek <6), otherwise `zkg install zeek/ncsa/bro-simple-scan` (Zeek 6+, verified on 8.0.9); if neither is available the build still succeeds and stage 4 runs TRW alone.
* Threshold note: Zeek 6+ counts RFC 1918 space as local and bro-simple-scan then needs 250 failed host+port pairs from a local scanner (25 for remote). Internal recon is what forensics looks for, so `nextrace.zeek` redefines `Scan::local_scan_threshold` and `Scan::scan_threshold` to 25 (guarded by `@ifdef`, so the file loads without the package). Verified on the scenario capture: `Scan::Port_Scan` for 10.0.0.99 is emitted and corroborates the TRW finding.
* Outside the container set `NEXTRACE_FORENSICS_ZEEK_BIN` / `..._ZEEK_SCRIPTS`; with no `zeek` on PATH the job completes on the P4 baseline and says so.
* What Zeek adds per stage: UIDs for evidence and R1 correlation (6), names for domain IOCs (3), hashes for file IOCs (3), `Scan::` notices (4), notices/weird on the timeline (6), Community ID in the flow export (2).

## 4. MISP integration

* **Sync, don't query.** `DbForensicEngine.sync_misp()` (worker timer, or `scripts/forensics_worker.py --misp-sync`) pulls `to_ids` attributes of types `ip-src/ip-dst(|port)`, `domain`, `hostname`, `domain|ip`, `md5/sha1/sha256`, `filename|hash` for the last `misp_last` window, builds a versioned `IocSnapshot` (`nextrace-ioc-snapshot/2`), writes the cache file, stores it content-addressed (`kind=artifact`) and registers it in `objects` with an `audit_log` row (`forensics.misp_sync`). Reports cite `summary.ioc_snapshot.version`.
* Per indicator the snapshot keeps `IocContext` (event id/info, threat level, tags, `to_ids`, sightings, attribute id). Where the same value appears in several events the highest threat level wins.
* Feedback path (opt-in, `misp_push_sightings`): `MispClient.add_sighting` exists; wiring it into stage 9 is part of the report work.
* No MISP configured ⇒ IOC matching still works with inline or object-store snapshots and the report states which one was used.

## 5. Database and main-pipeline integration

* Same `conn_factory` and `LocalObjectStore` as the API (`core.composition.build_context` injects them; the worker calls `default_conn_factory()` + `Settings.object_store_root`). Tables touched: `uploads`, `objects`, `forensic_analyses`, `forensic_findings`, `audit_log`, `investigation_links`. No new tables or migrations; MISP context, UIDs and priorities travel inside `summary` (JSONB) and the report object.
* Job claim, stage run, findings insert, artifact/report registration and status update happen in **one transaction**, so a crash mid-job leaves the row `queued`/`running` to be retried, never half-written.
* Bridge to live investigations stays `link_finding` → `investigations.link_object` (authorised, audited).

## 6. Deployment

```bash
cp .env.example .env     # set NEXTRACE_PSEUDONYM_PEPPER, POSTGRES_PASSWORD, NEXTRACE_FORENSICS_MISP_URL/KEY
docker compose -f docker-compose.forensics.yml up --build db migrate forensics-worker
docker compose -f docker-compose.forensics.yml --profile misp up -d      # optional local MISP (https://localhost:8443)
```

The worker is single-process, polls every `worker_poll_s`, syncs MISP every `misp_sync_interval_s`,
stops cleanly on SIGTERM, and is bounded by `packet_budget` / `flow_budget` (memory) and
`zeek_timeout_s` (CPU). Scale out by running more worker replicas: `SKIP LOCKED` makes the queue safe.

## 7. Resource notes (context-switch overhead)

* One job = one process, one scratch directory, one Zeek run; no threads, no per-stage processes. Stage order is chosen so that each pass over the flow table is a single linear scan (TRW per source, beacon groups per tuple).
* Zeek runs once and all later stages read the parsed bundle from memory; nothing re-reads the capture.
* The flow export streams gzip to disk; the report Markdown is built from the already-computed summary.

## 8. AI/ML/DL opportunities (next step, not implemented)

| Stage | Candidate model | What it would improve | Guard rails |
|---|---|---|---|
| 4 scan | Learned priors for TRW (θ₀/θ₁ per subnet/service) or a GBM over per-source features (fail ratio, port entropy, dst spread) | fewer false positives on noisy segments (scanners vs. misconfigured apps) | keep TRW as the labelled baseline; model output is a confidence modifier, not a verdict |
| 5 beacon | 1-D CNN / autoencoder on inter-arrival + size sequences (jittered beacons, sleep-skew), FFT/periodogram features | catch jittered C2 that breaks CV thresholds | report `method=` and keep robust-CV as fallback |
| 3 IOC | Domain-generation detection (char-level LSTM/CNN on SNI/DNS names), IP reputation embeddings | matches without an explicit indicator | never create an `ioc_match`; emit a separate rule id with its own confidence |
| 6 timeline | Sequence models (Transformer over Zeek-UID event sequences) to propose attack-chain hypotheses; graph clustering on host–host–UID graph | richer correlation than R1–R3 | stays "observation only" until validated |
| 7 priority | Learning-to-rank from analyst feedback (links, dismissals) | ranking that reflects this SOC's priorities | weights recorded on every score; retraining audited |
| 7 hypotheses | Learn P(E\|H) / P(E\|¬H) and priors from labelled cases (ATT&CK evaluations, red-team exercises); replace naive Bayes with a structured Bayesian network or ProbLog program where evidence is correlated | calibrated posteriors instead of expert defaults | keep the KB as the auditable baseline; report LR alongside posterior |
| 9 report | LLM narrative over the JSON report (platform's `llm_enabled` slot) | executive summary and finding explanations | output is never evidence; template sections remain |

Shared platform plumbing already exists for model slots (`model_versions`, content-addressed
artifacts, `mlcommon`) so these can be added as optional stages without touching stages 1–8.

## 9. Stage 7 — hypothesis validation for missing evidence

### 9.1 Why the pipeline needs it

Stages 3–6 report what was observed. A DFIR conclusion also depends on steps nobody observed: how a
beaconing host was first entered, whether a scanning host is compromised or an authorised scanner,
whether a remote session was lateral movement. Without a principled way to reason about those gaps
an analyst either over-claims (treating absence as innocence) or under-claims (ignoring strong
indirect evidence).

### 9.2 What the literature does, and what this stage adds

| Source | Contribution | Taken into stage 7 |
|---|---|---|
| Liu, Singhal & Wijesekera, *A Logic-Based Network Forensics Model for Evidence Analysis* (IFIP WG 11.9, 2015, NIST) | Prolog/MulVAL rules turn evidence into an evidence graph; **abductive reasoning** lists every rule that could cause an observed post-condition (e.g. `execCode(dbServer, user)`); an **anti-forensics database** decides which hypothesis explains missing or destroyed evidence; acceptability rules (`timeOrder`, relevance, explicit negation). In their experiment the extended model recovered two attack paths the base model missed (phishing via the stolen admin session, and workstation → database server after evidence was wiped) and removed one path built on inadmissible evidence. Their stated open problem: choose the best explanation among several. | abduction from observed facts to causes; a gap knowledge base (`GAPS`) restating the anti-forensics table for a network sensor; `timeOrder` as a hard check; evidence graph output; explicit negative knowledge (`known_scanners`) |
| Liu, Singhal & Wijesekera, *A Probabilistic Network Forensic Model for Evidence Analysis* (IFIP 2016, Advances in Digital Forensics XII, pp. 189–210) | Maps the evidence graph to a Bayesian network: P(H\|E) by Bayes' theorem with P(E\|H) and P(E\|¬H) from expert knowledge; joint posterior along an attack path; cumulative false-positive rate by noisy-OR. The paper states that it does **not** estimate false negatives. | Bayes with expert likelihoods, posterior per hypothesis, noisy-OR across a host's hypotheses |
| ENFSI *Guideline for Evaluative Reporting in Forensic Science*, approved version 3.0 (2015) | Report the strength of findings as a likelihood ratio and/or its verbal equivalent: 2–10 weak, 10–100 moderate, 100–1,000 moderately strong, 1,000–10,000 strong, 10,000–1,000,000 very strong, above that extremely strong; reciprocal values support the alternative. | `verbal_lr`; every hypothesis reports its LR and verbal equivalent next to the posterior |

**The gap this stage closes:** neither paper prices missing evidence. Stage 7 adds a visibility term
for each predicted observable, so missing evidence is weighed by whether the sensor could have seen it:

```
present, confidence c :  LR = (p / f) ** (2c - 1)
absent,  visibility v :  LR = (1 - v·p) / (1 - v·f)
posterior odds = prior odds × Π LR
```

`p` = P(observable | H), `f` = P(observable | not H). When `v = 0` (detector did not run, host not on
the segment, evidence predates the capture, no intelligence, no Zeek names) absence is neutral and the
gap is named with the next collection step. When `v = 1` absence counts against H, which is how
"refuted" verdicts arise. Confidence scales how much of `p/f` a finding earns; it is not multiplied in
as a second probability because `f` already contains the detector's false-positive rate.

### 9.3 Algorithm

1. **Facts** from findings and flows: `scan`, `beacon`, `ioc_contact`, `ioc_domain`, `ioc_file`,
   `inbound_from_ioc`, `remote_service_conn` (internal→internal SMB/RDP/SSH/WinRM/VNC/RPC, established),
   `inbound_external_session`, `large_upload` (≥ `hyp_upload_bytes`, out/in ≥ `hyp_upload_ratio`). Each
   fact keeps an evidence id (`E*` for findings, `F*` for flow aggregates), time, confidence and Zeek UIDs.
2. **Abduction.** Facts instantiate `c2_channel`, `internal_recon`, `initial_access`, `lateral_movement`
   (only from or to suspicious hosts) and `exfiltration` (only from suspicious hosts or to a C2 peer).
   Every suspicious internal host also receives the causes that must exist: `initial_access(host)` and,
   if none was observed, `c2_channel(host)`. Analysts add their own hypotheses through `params.hypotheses`.
3. **Evaluation** as above, with a time-order check: lateral movement and exfiltration must follow the
   host's first suspicious activity, and initial access must precede it within `hyp_lookback_s`.
   Out-of-order evidence is reported and does not support the hypothesis.
4. **Propagation.** P(compromised) per host is the noisy-OR of its evidence-anchored hypotheses and of
   lateral movement into it. Causes and consequences take the prior
   `base + (compromised_prior − base) × P(compromised)`, iterated for `hyp_max_rounds` lateral hops.
5. **Verdict.** `supported` ≥ 0.8, `plausible` ≥ 0.5, `refuted` ≤ 0.05 when mean visibility ≥ 0.5,
   otherwise `inconclusive` (all thresholds are settings).
6. **Output.** One `hypothesis.v1` finding per hypothesis; `summary.hypotheses` holds supporting,
   missing and out-of-order evidence, alternatives to exclude, `explains` / `explained_by` links (the
   paper's `with_hypothesis` check) and next steps; `summary.host_compromise`; an evidence-graph JSON
   artifact (`nextrace-evidence-graph/1`: host, evidence, hypothesis and missing-evidence nodes).
   Stage 8 adds +0.05 per supported or plausible hypothesis a finding supports.

### 9.4 What it changes on the scenario capture

Run on the test scenario (benign web traffic, a SYN scan from 10.0.0.99, a 20 s beacon from 10.0.0.7 to
203.0.113.5, IOC snapshot listing 203.0.113.5 at MISP threat level 1, no Zeek):

| Hypothesis | Origin | Prior | LR (ENFSI) | Posterior | Verdict | What the analyst learns |
|---|---|---|---|---|---|---|
| 10.0.0.7 controlled from 203.0.113.5 | anchored | 0.05 | 506 (moderately strong) | 0.96 | supported | beacon and IOC agree; domain and hash IOCs could not be checked (gaps named) |
| 10.0.0.99 performed service discovery | anchored | 0.05 | 52 (moderate) | 0.73 | plausible | an authorised scanner is not yet excluded; with `known_scanners` the LR drops below 1 |
| 10.0.0.7 first accessed over the network | abduced cause | 0.48 | 1 (no support) | 0.48 | inconclusive | entry evidence predates the capture; next step names the host and the time range to collect |
| 10.0.0.99 has its own C2 channel | abduced cause | 0.38 | 0.44 (weak, for the alternative) | 0.21 | inconclusive | no beacon or IOC contact in a partly observable window lowers it; a longer capture is needed |

Without the stage the report would hold a beacon, an IOC hit and a scan. With it the report states
which host is compromised and how strongly, which steps are missing, why each is missing, and what to
collect next. That last part is the investigation plan the logic-based paper produced by hand.

### 9.5 Limitations

* Likelihoods and priors in `hypothesis_kb.py` are expert defaults (**RESEARCH REQUIRED**), recorded in
  every report, to be re-estimated from labelled cases (section 8).
* Observables are treated as conditionally independent given H (naive Bayes), as the 2016 paper assumes
  for parents of a rule node.
* Compromise propagation is approximate: a fixed number of lateral hops, no cycle handling beyond that.
* Hypotheses cover network-observable ATT&CK steps; host-only steps (T1070 log wiping, T1566 phishing)
  appear as alternatives and gaps, not as hypotheses.
* No contract change: `hypothesis.v1` uses the existing finding contract; the analysis runs by default
  and can be disabled with `params.hypothesis_validation=false` or `NEXTRACE_FORENSICS_HYPOTHESIS_ENABLED=false`
  (IR-005 asks for an explicit `AnalysisKind`).

**Sources:** Liu, Singhal & Wijesekera 2015 (the paper attached to this task);
[A Probabilistic Network Forensic Model for Evidence Analysis (NIST CSRC)](https://csrc.nist.gov/pubs/conference/2016/09/20/probabilistic-network-forensics-model-for-evidence/final);
[ENFSI Guideline for Evaluative Reporting, v3.0](https://roebuckforensics.com.au/wp-content/uploads/2024/07/ENFSI-Guideline.pdf);
Jung, Paxson, Berger & Balakrishnan 2004 for stage 4.
