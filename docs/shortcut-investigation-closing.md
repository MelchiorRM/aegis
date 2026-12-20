# Shortcut investigation: closing note (TCP window columns)

**Status: APPROVED by the owner on 2026-12-20; the investigation is closed.** Closes the investigation of `docs/shortcut-investigation-plan.md`
(approved 2026-12-06), which the Config B closure record required (`docs/decisions/config-b-closure.md`, section 4,
item 1). It collects what was found and what stays open; the evidence is in the stage notes:
- `docs/shortcut-s1-findings.md` (S1, approved 2026-12-19);
- `docs/shortcut-s2-findings.md` (S2, approved 2026-12-20);
- `docs/shortcut-s3-findings.md` (S3, approved 2026-12-20);
- `docs/decisions/tcp-window-columns.md` (the decision, approved 2026-12-20, rule 5 added after S3).

## 1. The question and the answer
Config B found `portscan` depending on the TCP window columns (drop 0.25 to 0.31), and `bot` dropping 0.339 when
their zeros were replaced by the training median.

- **Portscan relies on why the backward window is zero.** On improved CICIDS2017 that zero is the RST reply of a
  closed port: scanning behaviour, not a testbed value. The dependence holds on raw rows; for distinct flows only
  the loss from dropping the columns remains.
- **Bot does not rely on its own window values.** Its 0.339 drop came from the imputation itself: median-filled
  zeros make benign rows look anomalous, the threshold rises, and bot falls below it. Under every change to these
  columns bot's model is also unstable across seeds.
- **The testbed values** (dos's day and operating-system windows) are real, but carry almost no recall.
- **Tool and host fingerprints** (nmap's 1024, CIC-DDoS2019's 5840) identify the traffic their generators make, in
  both captures examined. That is the general risk, and the reason for the guardrail.

## 2. Acceptance criteria (plan section 6)
1. **Meaning settled: met** (S1). Three causes of a 0: not TCP, unobserved, real zero. Every backward real zero
   is an RST reply on improved CICIDS2017.
2. **Origin assessed: met, with open points** (S1, S3).
   - Portscan: behaviour (RST) plus a tool value (1024).
   - dos: the testbed (operating-system defaults), and extractor-dependent for long connections.
   - Bot: no reliance on its own values.
   - Open: the backward values 229 to 247 (section 4).
3. **Dependence measured: met** (S2, 120 fits, determinism and Config B replication exact).
4. **Decision recorded: met.** Keep the columns; guardrail; no imputation; rule 5 on encodings.
5. **Guardrail in place: met, pending the owner's review of this note.**
   - Module: `src/aegis/evaluation/window_guardrail.py`; tests: `tests/test_window_guardrail.py`.
   - Rule 2, the ablation: `run` measures the window-dropped ablation per held-out family and seed with S2's
     statistics and shortcut rule. `require_window_ablation` refuses any results folder without a complete one.
     A test fails if any new model-fitting module in `src/aegis` does not use the guardrail. Frozen and signed code
     (Config A, Config B, S2) is exempt and unchanged.
   - Rule 3, no imputation: before any fit, the guardrail checks every frame the model will see.
     - A window 0 or -1 must arrive unchanged.
     - No window value may be missing, since the frozen preprocessing median-imputes missing values.
     - Any treatment that neutralizes a window column is refused.

     Tests cover a 0 or -1 turned missing, set to the median or set to a constant; Config B's
     `neutralize_missing_markers`; and a pipeline that imputes at scoring time, which is stopped before any fit.
   - Rule 5, encodings: scoring on another extractor's encoding is refused unless both sides are mapped.
     `map_encoding` is the mapping (S1's zero causes). It gives identical features for the same flows written by
     the improved extractor and by CICFlowMeter-V3, and refuses data without `Protocol`.
   - Not done: the guardrail module has not been run on real data. Its measurement is S2's V1, which was
     (S2 findings, section 2), so no separate run was made.
   - It applies to the improved release's column names. Data in other extractors' names is refused, not
     silently left un-ablated.
6. **Limits stated: met by section 3.**

## 3. Limits
- **No independent test of portscan's dependence.**
  - The original CICIDS2017 is the same capture.
  - CIC-DDoS2019 has no scan traffic.
  - CSE-CIC-IDS2018 stays closed until Phase 5.
- **One capture for every measured effect.** S2 is a sensitivity analysis on improved CICIDS2017, not a
  generalization test.
- **Five seeds:** Wilcoxon cannot go below 0.0625. Bot's and portscan's seed spreads are large.
- **Views:** portscan's cause dependence holds on raw rows only. Its raw test set is about 231,000 rows of about
  1,540 distinct flows.
- **Labels:**
  - Portscan's window signal rests on the improved release's labels: the same probe pair is labelled benign in
    the original.
  - CIC-DDoS2019's labels conflict on 69% of rows.
- **The RST explanation** is confirmed only where the RST column is trustworthy (improved release). The original
  release and CICFlowMeter-V3 report 0 RST on every attack zero.
- **Origins rest partly on general knowledge:** operating-system defaults and nmap's probes (S1 section 2). The
  5840 of CIC-DDoS2019 is not attributed to a tool or a host.
- **Hypotheses never confirmed** (rows cannot be linked across releases):
  - original-release scan probes labelled benign;
  - flow segmentation behind the original's dos values.
- **Not a robustness claim.** Meeting these criteria closes the investigation. It does not make any detector
  robust: the guardrail reports the dependence beside every result, it does not remove it.

## 4. Open work (owner, 2026-12-20)
1. **Seed instability under window treatments.** Bot's recall spread across seeds goes from 0.03 (reference) to
   0.28–0.46 under V1 to V4. Portscan's reference spread is already 0.29. What makes the model's result change
   this much from seed to seed: the training sample, the threshold, or a few rows near it? Data already on disk:
   `results/shortcut_s2/` (per-seed folds, thresholds), so a descriptive first pass needs no new fits.
2. **The backward values 229 to 247.** Determine their origin: traffic behaviour, extraction, or host
   characteristics.
   - Facts so far: they lead dos's backward values in both CICIDS2017 releases (235 and 229), appear in bot (237)
     and portscan, and in CIC-DDoS2019 (Syn 247, UDP-lag 235).
   - So they recur across extractors and captures. That argues against a single host. What they mean for
     "initial window" is not yet known.

## 5. Next
- **Owner review of this note:** on approval, the investigation closes.
- **Then:** the two items of section 4, each starting descriptively from data on disk.
