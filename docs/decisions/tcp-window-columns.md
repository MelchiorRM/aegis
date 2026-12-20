# Decision record: the TCP window columns in future pipelines

**Engineering decision record**, acceptance criterion 4 of `docs/shortcut-investigation-plan.md`. The evidence is in
`docs/shortcut-s1-findings.md` and `docs/shortcut-s2-findings.md`, both approved by the owner.

- **Status: APPROVED by the owner on 2026-12-20** (option "keep, with guardrail", chosen from four: keep with
  guardrail, drop both, re-encode as zero cause, decide after S3).
- **Columns:** `FWD Init Win Bytes` and `Bwd Init Win Bytes` (improved CICIDS2017), and their counterparts in other
  datasets (`Init_Win_bytes_forward`/`_backward` in the original release and CIC-DDoS2019).

## 1. Decision
1. **Keep both columns as they are** (S2's V0) in future pipelines. Config A and Config B stay frozen and unchanged.
2. **Guardrail (criterion 5, to be built):** every standard evaluation on a dataset that has these columns also
   reports the window-dropped ablation (S2's V1) for each held-out family, with S2's statistics (paired by seed,
   bootstrap interval, classification, shortcut rule). A result is reported with its ablation beside it.
3. **No one-sided neutralization:** window zeros are never replaced by the training median or any other imputed
   value, in training or in scoring. A zero is kept as recorded. If a later design needs to encode it, it uses
   the zero-cause categories (not TCP / unobserved / real zero) defined in S1.
4. **Revisit after S3:** S3a (original release) and S3b (CIC-DDoS2019) may change this decision. Until then it
   applies to improved CICIDS2017 only.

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
