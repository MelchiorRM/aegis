# Shortcut investigation plan: TCP window features on improved CICIDS2017

**Status: APPROVED by the owner on 2026-12-06, and S1 authorized to start.** Decision 3 (S3's independent data) is
still open, and S2 needs its own pre-registration and compute approval (section 7). Phase 2, step 2 of the approved
decision record (`docs/decisions/config-b-closure.md`, section 4, item 1). That record requires written acceptance
criteria before work on a gate starts: they are in section 6.

## 1. What is being investigated, and why it is one feature group
Config B's shortcut audit found, on improved CICIDS2017 (`docs/config-b-results.md`, section 6):
- `portscan` depends on the TCP window features in every arm (drop 0.245 to 0.309);
- `bot`, in arm A, depends on the "missing-value markers" (drop 0.339).

**On this dataset both are the same two columns:** `FWD Init Win Bytes` and `Bwd Init Win Bytes`.
- `no_tcp_window` drops them.
- `neutralize_missing_markers` replaces their value 0 with the training median. The improved release never writes
  -1. An unobserved window is written as 0, and 0 also covers about 238k TCP rows with a real zero window
  (`data/cicids2017_improved/FORMAT_CHECK.md`; profile in `src/aegis/experiments/artifacts.py`).
- So the bot result is about the window value 0, and the portscan result about the window values in general.

Phase 1 recorded the same dependency (5 of 16 comparisons) and left its cause unresolved (CSE pre-registration 6.3).
It also found that the window does not explain most of the improved release's transfer, and that bot detection
depends on portscan rows being in training (`results/config_a_artifacts_improved/analysis/FINDINGS.md`).

## 2. Questions
- **Q1, meaning:** what do the two columns record in this extractor? The initial window of the first packet in each
  direction, and 0 when that direction has no packet or a zero window. Which of the two cases does each 0 belong to?
- **Q2, origin:** do the values the model relies on reflect attack behaviour, or properties of the testbed, such as
  the operating system or tool of the attacker machine and the victims? A window value fixed by the attacker's OS
  is a collection artifact; a value caused by how the attack works is not.
- **Q3, size of the dependence:** how much held-out-family recall each family loses without the columns, with the
  zero split into "unobserved" and "real zero", measured as a standing ablation baseline beside Config A.
- **Q4, independent data:** does the dependence hold on independent data with a compatible schema?

## 3. Stages
### S1. Descriptive analysis, no model fits
- Per family, per capture day and per host role (attacker, victim, benign): distribution of both columns; share of
  0; share of 0 explained by no packet in that direction (`Bwd Packets` = 0 and the forward equivalent); the most
  common values and how many rows carry each.
- Whether specific values identify a family on their own (for example a scanner's fixed window), and on which
  hosts they occur.
- Development data only, which has already been used in full by Phase 1 and Config B. Output: a findings note.
- Compute: minutes on the local machine. No identity is needed, because nothing is fitted.

### S2. Ablation baseline (model fits)
- Config A's protocol, unchanged except for the feature set, under a new identity and a short pre-registration:
  1. reference (Config A's features);
  2. both window columns removed;
  3. window kept, with "unobserved" (no packet in that direction) encoded separately from a real zero;
  4. window kept, with the values that S1 finds testbed-specific removed or binned, if S1 finds any.
- Five fold seeds, the four held-out families, raw recall at 1% target FPR as the primary outcome, the same rule
  and statistics as Config B. Variants 3 and 4 are defined from S1's findings before S2 is registered.
- Compute estimate: four variants by about 25 fits, in the range of Config B's stage 4c (3.5 CPU-h per 100 fits),
  so about 4 to 6 CPU-h. The estimate is replaced by a measured calibration before registration.

### S3. Independent data
- No independent dataset with this schema is available without touching protected data:
  - the original CICIDS2017 release is the same capture, processed by an older extractor, so it is not independent;
  - UNSW-NB15 has window columns (`swin`, `dwin`) with different semantics;
  - CSE-CIC-IDS2018 is the Phase 5 external dataset and stays untouched until every compared configuration is frozen.
- Proposed: S3 reports the original-release comparison as a cross-extractor check, not as independent validation,
  and records independent validation as open until Phase 5. The owner decides (section 7).

## 4. Constraints
- Config A (`25685b84dd83f65c`) and Config B (`7b900fea59b6cf35`) stay frozen. S2 is a new configuration with its own
  identity, not a change to either.
- CSE-CIC-IDS2018 is not opened.
- The superseded exploratory run (`results/config_a_exploratory_improved`) stays unread, and the failed amended run is
  not repeated or reinterpreted (amendment 2 to 6.2).
- No Phase 1 or Config B verdict is revised. Findings are reported beside them.
- Every result, null or negative, is reported.

## 5. Deliverables
1. S1 findings note: what the columns mean, how the zeros split, and whether testbed-specific values exist.
2. S2 pre-registration, run and results, with audit evidence in `docs/audits/` as for Config B.
3. A recommendation for how future pipelines treat the window columns (keep, drop, re-encode), for owner decision.
4. A permanent guardrail: the window ablation and per-family results added to the standard evaluation, with a test.

## 6. Acceptance criteria (the gate passes when all hold)
1. **Meaning settled:** every 0 in both columns is classified as "unobserved" or "real zero", with counts per family.
2. **Origin assessed:** for each value or value range the models rely on, the evidence for "behaviour" or "testbed
   artifact" is written down, including where it cannot be decided.
3. **Dependence measured:** S2's per-family drops, intervals and classifications are reported for every variant.
4. **Decision recorded:** the owner has decided how future pipelines treat the window columns.
5. **Guardrail in place:** the window ablation runs in the standard evaluation and a test checks it.
6. **Limits stated:** what remains open, including independent validation, is recorded.

Until all six hold, no detector is described as robust (decision record, section 4).

## 7. Decisions needed from the owner
1. Approve this plan, or change it.
2. May S1 start on approval? It fits nothing and reads only development data that is already fully used.
3. S3: accept the cross-extractor check plus "independent validation open until Phase 5", or name another dataset.
4. S2 needs its own pre-registration and compute approval later, after S1. Nothing in S2 runs before that.

**Recorded (owner, 2026-12-06):** 1, approved as written; 2, S1 starts on approval; 3, open; 4, unchanged.
