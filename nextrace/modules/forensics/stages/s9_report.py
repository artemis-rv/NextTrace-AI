"""Stage 9 — Reporting. **TEMPLATE: the analyst-facing report is to be implemented later.**

What is final here:
  * ``ForensicReportV1`` (JSON, content-addressed, kind ``report``) with every finding, artifact,
    limitation and the algorithm/stat metadata; this is what the API serves and tests check.

What is a template (marked ``TEMPLATE`` in the output and in ``limitations``):
  * ``render_markdown`` — the human-readable DFIR report. The section skeleton follows the usual
    incident-report structure (executive summary, scope & evidence custody, timeline, hypotheses and missing evidence, findings by
    priority, indicators, MITRE ATT&CK mapping, limitations, appendix). Each section carries a
    ``TODO`` note describing what the finished version must contain. It is stored as an artifact
    (``text/markdown``) so the shape can be reviewed now, and replaced later without touching other
    stages. Candidates for the finished version: Jinja2 templating, STIX 2.1 / MISP event export,
    LLM-assisted narrative (see docs/person3/FORENSICS_PIPELINE.md, "AI/ML opportunities").
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from nextrace.contracts.forensics import ForensicReportV1
from nextrace.modules.forensics.context import TOOL, TOOL_VERSION, ForensicContext
from nextrace.storage.object_store import LocalObjectStore

TEMPLATE_BANNER = "<!-- TEMPLATE: nextrace-forensics report v3 skeleton. Sections marked TODO are not yet implemented. -->"


def render_markdown(ctx: ForensicContext, report: ForensicReportV1) -> str:
    """TEMPLATE renderer. Produces a reviewable skeleton; replace in a later iteration."""
    s = report.summary
    top = ctx.priority[:10]
    by_seq = {e.finding.seq: e for e in ctx.findings}
    lines = [TEMPLATE_BANNER, f"# Forensic analysis report (TEMPLATE) — {report.analysis_id}", "",
             f"Generated {report.generated_at.isoformat()} by {TOOL} {TOOL_VERSION}. Source SHA-256 `{report.source_sha256}`.", "",
             "## 1. Executive summary", "> TODO: 3–5 sentences for a non-technical reader: what was analysed, the most important finding, recommended next action.",
             f"- Findings: {len(report.findings)}; prioritised: {len(ctx.priority)}; analyses: {', '.join(report.analyses)}", "",
             "## 2. Scope and evidence custody",
             "> TODO: list upload/evidence ids, custody events (`audit_log`), who requested the analysis and under which investigation.",
             f"- Source: {s.get('source_format')} {s.get('source_bytes')} bytes, {s.get('source_packets')} packets, capture window {s.get('capture_first_ts')} .. {s.get('capture_last_ts')}",
             f"- Flows: {s.get('flows')} (Zeek: {s.get('zeek')}, flows with UID: {s.get('flows_with_uid', 0)})",
             f"- Intelligence: {s.get('ioc_snapshot', 'none')}", "",
             "## 3. Prioritised findings", "> TODO: one paragraph per top finding with analyst interpretation and confidence rationale.",
             "| rank | score | rule | ts | src | dst | technique | description |", "|---|---|---|---|---|---|---|---|"]
    for r in top:
        e = by_seq.get(r["seq"])
        if e is None:
            continue
        f = e.finding
        lines.append(f"| {r['priority_rank']} | {r['priority_score']} | {f.rule_id} | {f.ts.isoformat()} | {f.src_ip or ''} | {f.dst_ip or ''} | {f.technique_id or ''} | {f.description[:160].replace('|', '/')} |")
    lines += ["", "## 4. Timeline", "> TODO: rendered chronological narrative from `timeline.v1` / `timeline_correlation.v1` entries (consider a Mermaid gantt/timeline).",
              f"- timeline events: {s.get('timeline_events', 0)}, correlations: {s.get('timeline_correlations', 0)}", "",
              "## 5. Hypotheses and missing evidence",
              "> TODO: narrative per supported/plausible hypothesis, the alternatives excluded, and a collection plan built from the next steps.",
              "| id | verdict | posterior | LR (ENFSI) | hypothesis | missing evidence | next step |", "|---|---|---|---|---|---|---|",
              *(f"| {h['id']} | {h['verdict']} | {h['posterior']:.2f} | {h['lr']:.3g} ({h['verbal']}) | {h['statement']} | "
                f"{', '.join(a['observable'] for a in h['absent']) or 'none'} | {(h['next_steps'] or ['-'])[0]} |" for h in s.get("hypotheses") or []), "",
              "## 6. Indicators of compromise", "> TODO: table of matched indicators with MISP event links; export block for MISP (`misp.add_sighting`) / STIX 2.1.",
              *(f"- {ind} ({e.finding.rule_id})" for e in ctx.findings for ind in e.indicators), "",
              "## 7. MITRE ATT&CK mapping", "> TODO: group findings by technique with tactic names.",
              *(f"- {t}" for t in sorted({f.technique_id for f in report.findings if f.technique_id})), "",
              "## 8. Limitations", *(f"- {lim}" for lim in report.limitations), "",
              "## 9. Appendix: algorithms and parameters", "> TODO: full parameter dump per stage and stage timings.",
              *(f"- {k}: {v}" for k, v in sorted((s.get("algorithms") or {}).items())), ""]
    return "\n".join(lines)


class ReportStage:
    name = "report"
    critical = True

    def __init__(self, store: LocalObjectStore, markdown_template: bool = True):
        self.store = store
        self.markdown_template = markdown_template

    def applies(self, ctx: ForensicContext) -> bool:
        return True

    def run(self, ctx: ForensicContext) -> None:
        ctx.finalize_sequence()  # idempotent: stage 7 already numbered when it ran
        partial = bool(ctx.stats.get("truncated_at_budget"))
        summary: dict[str, Any] = {"flows": len(ctx.flows), **ctx.stats, "is_partial_analysis": partial, "analysis_status": "partial" if partial else "complete",
                                   "findings": len(ctx.findings), "tool": TOOL, "tool_version": TOOL_VERSION, "algorithms": dict(ctx.algorithms),
                                   "finding_evidence": {str(e.finding.seq): {"uids": e.uids[:20], "indicators": e.indicators} for e in ctx.findings if e.uids or e.indicators},
                                   "evidence_ids": {e.context["eid"]: e.finding.seq for e in ctx.findings if "eid" in e.context}}
        if ctx.priority:
            summary["prioritized_findings"] = ctx.priority
        ctx.limit("report: analyst-facing Markdown report is a TEMPLATE skeleton (stage 9 to be completed)")

        base = dict(analysis_id=ctx.analysis_id, investigation_id=ctx.investigation_id, generated_at=datetime.now(timezone.utc), source_sha256=ctx.source_sha256,
                    analyses=ctx.analyses, findings=[e.finding for e in ctx.findings], limitations=ctx.limitations[:64])
        if self.markdown_template:
            draft = ForensicReportV1(**base, summary=summary, artifacts=ctx.artifacts)
            md_ref = self.store.put_bytes(render_markdown(ctx, draft).encode("utf-8"), "report")
            ctx.add_artifact(md_ref, "report", "text/markdown")
        report = ForensicReportV1(**base, summary=summary, artifacts=ctx.artifacts)
        ctx.report_ref = self.store.put_bytes(report.model_dump_json().encode(), "report")
        ctx.report_summary = summary
        ctx.algorithms["report"] = "forensic_report_v1_json+markdown_template_v3"
