# Decision record: the TCP window columns in future pipelines

**Engineering decision record**, acceptance criterion 4 of `docs/shortcut-investigation-plan.md`. The evidence is in
`docs/shortcut-s1-findings.md` and `docs/shortcut-s2-findings.md`, both approved by the owner.

- **Status: APPROVED by the owner on 2026-12-20; revisited after S3 the same day, decision unchanged, rule 5
  added by the owner; rule 5 amended 2026-12-21 (backward window semantics).** Original choice (option "keep, with guardrail", chosen from four: keep with
  guardrail, drop both, re-encode as zero cause, decide after S3).
- **Columns:** `FWD Init Win Bytes` and `Bwd Init Win Bytes` (improved CICIDS2017), and their counterparts in other
  datasets (`Init_Win_bytes_forward`/`_backward` in the original release and CIC-DDoS2019).

## 1. Decision
1. **Keep both columns as they are** (S2's V0) in future pipelines. Config A and Config B stay frozen and unchanged.
2. **Guardrail (criterion 5; built 2026-12-20 as `src/aegis/evaluation/window_guardrail.py`, tests in
   `tests/test_window_guardrail.py`):** every standard evaluation on a dataset that has these columns also
   reports the window-dropped ablation (S2's V1) for each held-out family, with S2's statistics (paired by seed,
   bootstrap interval, classification, shortcut rule). A result is reported with its ablation beside it.
3. **No one-sided neutralization:** window zeros are never replaced by the training median or any other imputed
   value, in training or in scoring. A zero is kept as recorded. If a later design needs to encode it, it uses
   the zero-cause categories (not TCP / unobserved / real zero) defined in S1.
4. **Revisited after S3 (2026-12-20, `docs/shortcut-s3-findings.md`, approved): the decision stands.** S3 found no
   reason to drop or re-encode the columns, and no independent test of portscan's dependence (CIC-DDoS2019 has no
   scan traffic; CSE-CIC-IDS2018 stays closed until Phase 5).
5. **Cross-extractor encoding (added 2026-12-20, owner):** a model trained on one extractor's window encoding is not
   scored on another extractor's data unless −1 and 0 are mapped explicitly first. The extractors differ:
   - **Improved CICIDS2017** writes 0 for not TCP, unobserved and real zero alike.
   - **The original CICIDS2017 release and CICFlowMeter-V3 (CIC-DDoS2019)** write −1 for not TCP and unobserved,
     and 0 only for a real zero.

   S1's zero-cause categories (not TCP / unobserved / real zero, per direction, from `Protocol` and the packet
   counts) are such a mapping. On data without `Protocol`, the mapping is incomplete, and that is reported, not
   assumed away.

   **Amendment (2026-12-21, owner; `docs/bwd-window-values-findings.md`):** mapping −1 and 0 is necessary but not
   enough for the backward column.
   - **The extractors may keep different packets under the same name.** In the improved release, "Bwd Init Win
     Bytes" is the window of the flow's **last** backward packet: the extractor overwrote it on every backward
     packet until commit `2ad81fd` (2023-07-18), after the release. From that commit on, the same fork keeps the
     first non-zero backward window. Which packet the original release and CICFlowMeter-V3 keep is not
     established.
   - **So the backward window is compared, or scored across extractors, only between extractors known to keep the
     same packet.** Where that is unknown, the backward column is left out of the cross-extractor comparison, and
     the omission is reported.
   - **The forward column** is the flow's first packet (the SYN) in the versions examined. Its encoding still
     falls under the mapping above.
   - **Reading the improved release's backward zero:** the flow's last backward packet was a reset (window 0).

## 2. Why (from S2, raw view, 1% target FPR, 5 seeds)
- **No alternative improved recall for any family.** Every variant's mean was at or below the reference's.
- **Dropping the columns (V1)** costs portscan −0.309 (interval −0.521 to −0.097; −0.161 deduplicated), with bot
  inconclusive (−0.172) and dos and brute_force unchanged.
- **Re-encoding as zero cause (V3)** recovers part of portscan's loss on raw rows only (V3 − V1 +0.209, 0.078 to
  0.340; deduplicated +0.014, inconclusive), and costs bot −0.482 with large seed spread.
- **What portscan relies on is behaviour:** the backward zero is the RST reply of a closed port (S1). It is not a
  testbed or tool value.
- **The testbed values** (dos's day and operating-system windows, S1) carry almost no recall: 0.002 to 0.004.
- **Neutralizing zeros always hurt** (V4 to V6), through a higher threshold: benign rows with imputed values score
  as more anomalous. This is the cause of Config B's bot drop under `neutralize_missing_markers`.

## 3. What this does not establish
- **Not a robustness claim.** No detector is described as robust until all six acceptance criteria hold (plan
  section 6); criteria 5 (guardrail) and 6 (limits, S3) are open.
- **Portscan depends on the columns.** Its reported recall carries that dependence and is read with the
  ablation beside it, in both the raw and the deduplicated view.
- **Bot's instability under feature changes** is unexplained and stays open.
