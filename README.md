# NextTrace-AI

Network attack forecasting research and platform.

## Current focus: Paper A (comparison of models and datasets)

After an attack has started, predict from network alerts:
- **H1: the attacker's next different ATT&CK tactic** (15 tactics in v19, plus END). Reported as top-1/top-2/top-3 accuracy and macro-F1.
- **H2: the time until that tactic starts.** Reported as error on log time and 10–90% interval coverage.

| | |
|---|---|
| **Datasets** | CPTC-2018 Suricata alerts from the SAGE repository (leave-one-team-out); NF-CSE-CIC-IDS2018-v3 flows (paired-day split) |
| **Compared models** | majority, Markov-1, n-gram, HMM (Chadza-style), Random Forest; LSTM + attention (ours), GRU, Transformer; rSPDFA (reproduction pending). Time: per-tactic quantiles, last gap, semi-Markov Weibull, our log-normal time head |

## Layout

| Path | What |
|---|---|
| `forecaster/` | **Paper A code** (package `ntforecast`): readers, episodes, targets, encoder arms, heads, baselines, run scripts, tests. See `forecaster/README.md` |
| `research_notes/` | Research notes, kept local (gitignored). Start at `research_notes/finalized/` (design, results §8a–8e, roadmap) and `research_notes/baseline_papers/extraction/00_SUMMARY.md` (baseline papers) |
| `nextrace/`, `tests/`, `migrations/`, `docker/`, `docs/` | The earlier product backend (storage, API, forensics pipeline, response connectors), kept for later integration. See `docs/backend/README.md` and `docs/database/README.md` |

Data lives outside git, in `E:/nextrace-data/`: events, sequences, runs, each with a manifest.

## Run (from `forecaster/`)

```bash
pip install -e .[test]
python -m pytest tests -q
python -m ntforecast ingest-cptc --root E:/nextrace-data --dataset cptc2018 --sage <SAGE repo> --cptc <alerts/cptc-2018/*.json.gz>
python -m ntforecast ingest-nf   --root E:/nextrace-data --dataset cic2018_nf --csv NF-CICIDS2018-v3.csv --attacker-flows
python -m ntforecast stats|sequences|train --root E:/nextrace-data --dataset <name> --config configs/<file>.yaml
python scripts/cptc_loto.py E:/nextrace-data          # our model, leave-one-team-out
python scripts/cptc_arms_loto.py E:/nextrace-data     # baselines + LSTM/GRU/Transformer, leave-one-team-out
python scripts/run_baselines.py <seqdir> label|tactic <out.json>
```
