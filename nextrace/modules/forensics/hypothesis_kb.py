"""Knowledge base for stage 7, hypothesis validation (owner: Person 3).

Network-forensics counterpart of the rule base + anti-forensics database in Liu, Singhal & Wijesekera,
"A Logic-Based Network Forensics Model for Evidence Analysis" (IFIP WG 11.9, 2015):

* ``HYPOTHESES`` are attack-step templates (the paper's interaction rules). Each names the evidence it
  predicts (``Observable``) with two likelihoods: ``p_h`` = P(evidence | H) and ``p_not_h`` = P(evidence | not H),
  the expert-knowledge inputs of the probabilistic follow-up (Liu, Singhal & Wijesekera, "A Probabilistic
  Network Forensic Model for Evidence Analysis", IFIP 2016, Eq. 1).
* ``GAPS`` explain why predicted evidence can be legitimately missing (the paper's anti-forensics table,
  Table 3), restated for what a network sensor can and cannot see. Each gap carries the next collection
  step an investigator should take.

All probabilities are published-style expert defaults, **RESEARCH REQUIRED** for this platform: they are
data, recorded in every report, and meant to be re-estimated from labelled cases.
"""
from __future__ import annotations

from dataclasses import dataclass

REMOTE_SERVICE_PORTS = frozenset({22, 23, 135, 139, 445, 3389, 5900, 5985, 5986})  # T1021.* sub-techniques
ANCHOR_KINDS = frozenset({"scan", "beacon", "ioc_contact", "ioc_domain", "ioc_file", "inbound_from_ioc"})


@dataclass(frozen=True)
class Observable:
    name: str
    p_h: float       # P(evidence present | H true): how often the step leaves this trace when it happened
    p_not_h: float   # P(evidence present | H false): benign base rate / false-positive rate
    detector: str    # pipeline algorithm that must have run for absence to mean anything ("flows" = always)
    why: str


@dataclass(frozen=True)
class HypothesisType:
    name: str
    technique: str
    tactic: str
    statement: str            # format(host=..., peer=...)
    base_prior: float         # P(H) for a host with no other sign of compromise
    compromised_prior: float  # P(H | acting host compromised); used when the prior is conditioned (tier B)
    observables: tuple[Observable, ...]
    alternatives: tuple[str, ...]


HYPOTHESES: dict[str, HypothesisType] = {h.name: h for h in (
    HypothesisType(
        "c2_channel", "T1071", "command-and-control", "{host} is controlled from {peer} over a command-and-control channel",
        base_prior=0.05, compromised_prior=0.5,
        observables=(
            Observable("beacon", 0.6, 0.02, "beacon_detection", "periodic check-ins are the common C2 pattern; jittered or on-demand C2 is missed"),
            Observable("ioc_contact", 0.4, 0.005, "ioc_match", "C2 infrastructure is often, not always, already in shared intelligence"),
            Observable("ioc_domain", 0.3, 0.005, "ioc_match", "domain IOCs only match when a name was observed"),
            Observable("ioc_file", 0.2, 0.001, "ioc_match", "tool transfer (T1105) over the channel with a known-bad hash"),
        ),
        alternatives=("software-update, telemetry or monitoring agent polling a vendor service (check the process on the host)",
                      "keep-alive of a legitimate long-lived client")),
    HypothesisType(
        "internal_recon", "T1046", "discovery", "{host} performed network service discovery",
        base_prior=0.05, compromised_prior=0.4,
        observables=(Observable("scan", 0.8, 0.01, "scan_detection", "TRW/Zeek scan logic detects active service discovery; slow scans are missed"),),
        alternatives=("authorised vulnerability scanner or asset-inventory system (pass params.known_scanners)",)),
    HypothesisType(
        "lateral_movement", "T1021", "lateral-movement", "{host} moved laterally to {peer} over remote services",
        base_prior=0.02, compromised_prior=0.3,
        observables=(
            Observable("remote_service_conn", 0.85, 0.1, "flows", "successful SMB/RDP/SSH/WinRM/VNC/RPC session between internal hosts"),
            Observable("peer_compromise_after", 0.4, 0.02, "beacon_detection", "the target later shows its own C2, IOC or scan activity"),
        ),
        alternatives=("administrator remote session, backup or management traffic (check change records and the account used)",)),
    HypothesisType(
        "exfiltration", "T1048", "exfiltration", "{host} exfiltrated data to {peer}",
        base_prior=0.02, compromised_prior=0.3,
        observables=(
            Observable("large_upload", 0.7, 0.03, "flows", "asymmetric outbound volume to one external peer"),
            Observable("ioc_contact", 0.3, 0.005, "ioc_match", "exfiltration endpoint already in intelligence"),
        ),
        alternatives=("backup, cloud sync or upload to a sanctioned service (verify who owns the destination)",)),
    HypothesisType(
        "initial_access", "T1190", "initial-access", "{host} was first accessed over the network from {peer}",
        base_prior=0.05, compromised_prior=0.5,
        observables=(
            Observable("inbound_external_session", 0.8, 0.3, "flows", "an exploit or remote-service login needs a successful inbound session; public services see many benign ones"),
            Observable("inbound_from_ioc", 0.3, 0.002, "ioc_match", "inbound session from known-bad infrastructure"),
        ),
        alternatives=("phishing (T1566), removable media (T1091) or valid accounts over VPN (T1078): non-network or out-of-segment vectors",
                      "on-host indicator removal (T1070) after access, which the network cannot see")),
)}

# Evidence-gap knowledge base: why predicted evidence may be absent, and what to collect next.
GAPS: dict[str, tuple[str, str]] = {
    "detector_not_run": ("the {detector} analysis did not run (not requested or failed), so missing {observable} carries no weight",
                         "re-run the job with that analysis enabled"),
    "host_not_visible": ("{subject} has no traffic in this capture (sensor placement, east-west traffic not mirrored)",
                         "collect PCAP/NetFlow from a sensor that sees {subject}, or endpoint telemetry"),
    "short_capture": ("the capture spans {duration:.0f}s; about {needed:.0f}s are needed to see {min_flows} beacon intervals at a {period:.0f}s reference period",
                      "analyse a longer window (proxy, firewall or NetFlow history of at least {needed:.0f}s)"),
    "no_ioc_snapshot": ("no threat-intelligence snapshot was available for this job",
                        "sync MISP (scripts/forensics_worker.py --misp-sync) or pass params.ioc_snapshot_sha256"),
    "no_domain_iocs": ("the intelligence snapshot holds no domain indicators", "add domain attributes in MISP or widen the sync window"),
    "no_names": ("no DNS/TLS/HTTP names were observed (Zeek unavailable, encrypted DNS or encrypted client hello, T1573)",
                 "enable Zeek or supply resolver logs through params.dns_metadata"),
    "no_file_hashes": ("no file hashes were extracted (Zeek files.log empty: encrypted transfer or Zeek unavailable)",
                       "collect endpoint or TLS-inspecting proxy artefacts for the host"),
    "outside_window": ("the expected evidence precedes the capture: it covers {coverage:.0%} of the {lookback:.0f}s before {first}",
                       "obtain PCAP/NetFlow/firewall/VPN logs for {subject} from {start} to {first}"),
    "late_in_capture": ("only {remaining:.0f}s of capture remain after {first}, too little to observe follow-on activity",
                        "obtain traffic for {subject} after {last}"),
    "truncated": ("the job stopped at its packet/flow budget; {fraction:.0%} of packets were analysed",
                  "re-run with a larger NEXTRACE_FORENSICS_PACKET_BUDGET / FLOW_BUDGET"),
}

# ENFSI Guideline for Evaluative Reporting in Forensic Science, approved version 3.0 (2015), LR verbal scale.
ENFSI_SCALE: tuple[tuple[float, str], ...] = (
    (1e6, "extremely strong support"), (1e4, "very strong support"), (1e3, "strong support"),
    (1e2, "moderately strong support"), (1e1, "moderate support"), (2.0, "weak support"),
)


def verbal_lr(lr: float) -> str:
    """ENFSI verbal equivalent of a likelihood ratio; LR < 1 reads as support for the alternative."""
    if lr <= 0:
        return "support for the alternative (LR=0)"
    x, side = (lr, "for the hypothesis") if lr >= 1 else (1.0 / lr, "for the alternative")
    for bound, label in ENFSI_SCALE:
        if x >= bound:
            return f"{label} {side}"
    return "no support for either proposition"
