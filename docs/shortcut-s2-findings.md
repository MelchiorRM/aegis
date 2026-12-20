# Shortcut investigation S2: findings of the TCP window ablation (improved CICIDS2017)

**Status: APPROVED by the owner on 2026-12-20.** Stage S2 of `docs/shortcut-investigation-plan.md`, run under the
registered protocol `docs/preregistration/shortcut_s2.md` (revision 2, with section 10 edited by the owner on
2026-12-19), identity `700c5d785267f742`, authorizations 2 (calibration) and 3 (main, rerun; the report follows).
Only development data was used, already used in full by Phase 1, Config B and S1.

- Run: on the local machine (WSL2, 8 CPUs, about 7 GB of RAM), command line `python -m aegis.shortcut_s2.experiment`,
  output `results/shortcut_s2/` (git-ignored); hashes in section 8.
- Times (wall): calibration 5 min, main 2 h 08 min, rerun 42 min, report 2 min. Peak memory 2.55 GB.
- Compute: **8.70 CPU-h** in total (planning estimate about 6, stop 12; calibration projected 8.05). Calibration
  measured 177 CPU-s per fit; main's fits averaged about 180 s, with an early stretch near 255 s.
- Windows was kept awake by a `SetThreadExecutionState` request for the whole run; the first attempt failed on
  quoting and was replaced about a minute after main started, before the first fold finished.

Variants (section 3 of the pre-registration): V0 `reference`; V1 `no_window` (window columns dropped); V2
`values_recoded` (zeros neutralized plus 6 zero-cause indicators); V3 `cause_only` (columns dropped plus the
indicators); V4 `values_only` (zeros neutralized); V5 `neutralize_train` (neutralized in training only); V6
`neutralize_eval` (V0's model, neutralized when scoring and when setting the threshold).

> **Cross-reference, 2026-12-21:**
> - From `docs/bwd-window-values-findings.md` (approved): the backward window column is the flow's **last**
>   backward packet's window. Portscan's dependence on "the zero's cause" (section 3) is a dependence on the flow
>   ending with the target's reset, still behaviour (a closed port's answer).
> - From `docs/seed-instability-findings.md` (approved): bot's and portscan's large seed spreads (section 2) come
>   from recall resting on a few tree votes, plausibly and for this capture only. Future reports give per-seed
>   values and oracle recall beside means. This note's per-seed values are in `results/shortcut_s2/results.csv`.
>
> No number in this note changes.

## 1. Checks (section 8): both passed
- **Determinism:** the rerun of V0 and V3 (80 rows) equals main in every column except timing. 0 differences.
- **Replication:** V1 and V4 equal Config B's arm-A `no_tcp_window` and `neutralize_missing_markers` rows exactly
  (40 of 40 each, 0 differences), including Config B's bot drop of 0.339. Calibration's seed-0 reference also equalled
  Config B's arm-A reference.
- **Before any fit:** the eligible families were the registered four, and the zero counts equalled S1's.

## 2. Primary results (section 6.1)
Raw-view recall at 1% target FPR, mean over seeds 0 to 4. Contrast = variant − reference, with the 95% bootstrap
interval. Bold: the interval lies below zero (*negative*).

| variant | bot | brute_force | dos | portscan |
|---|---|---|---|---|
| V0 reference | 0.937 | 0.574 | 0.998 | 0.672 |
| V1 no_window | 0.765: −0.172 (−0.417, 0.012) | 0.574: −0.000 | 0.995: **−0.003** | 0.363: **−0.309 (−0.521, −0.097)** |
| V2 values_recoded | 0.697: −0.240 (−0.540, 0.028) | 0.574: −0.000 | 0.996: **−0.002** | 0.625: −0.047 (−0.142, 0.055) |
| V3 cause_only | 0.455: **−0.482 (−0.825, −0.139)** | 0.574: −0.000 | 0.994: **−0.004** | 0.572: −0.100 (−0.247, 0.040) |
| V4 values_only | 0.598: **−0.339 (−0.654, −0.024)** | 0.565: −0.009 | 0.996: **−0.002** | 0.445: −0.227 (−0.533, 0.125) |
| V5 neutralize_train | 0.001: **−0.936** | 0.069: **−0.505** | 0.993: **−0.006** | 0.001: **−0.671** |
| V6 neutralize_eval | 0.043: **−0.893** | 0.494: **−0.080** | 0.998: 0.000 | 0.398: **−0.274** |

- Wilcoxon p is 0.0625 or more everywhere (the smallest attainable with 5 seeds); intervals and effect sizes are
  read first, as registered.
- Classification is not importance: the dos contrasts are *negative* at 0.002 to 0.006.
- **Seed spread:** the reference's recall standard deviation over seeds is 0.03 for bot and 0.29 for portscan. Under V1 to
  V4, bot's rises to 0.28–0.46. Bot results under these variants are unstable from seed to seed.

### Shortcut rule (continuity with Phase 1 and Config B)
Drop ≥ 0.10 with the interval above zero: **8 of 24** comparisons, no correction, none untestable.
- portscan: V1, V5, V6
- bot: V3, V4, V5, V6
- brute_force: V5

## 3. Registered readings (section 6.2), per family
| family | V1 | V3 | V4 | V2 − V4 | reading |
|---|---|---|---|---|---|
| portscan | negative | inconclusive | inconclusive | inconclusive | **dependence on the zero's cause** |
| bot | inconclusive | negative | negative | inconclusive | outside the readings |
| brute_force | inconclusive | inconclusive | inconclusive | inconclusive | none (no window dependence) |
| dos | negative | negative | negative | inconclusive | "both", at 0.002 to 0.004 |

- **portscan:** the reading "dependence on the zero's cause" holds. The secondary contrast V3 − V1 is *positive*,
  +0.209 (0.078, 0.340): with the values gone, the 6 cause indicators restore part of the recall. S1 traced every
  backward real zero to an RST reply, which is how a closed port answers a scan: behaviour, not testbed or tool.
  **This reading does not hold in the deduplicated view** (section 5).
- **bot:** outside every registered reading, so none is added. Dropping the columns is inconclusive, while
  dropping them and adding the indicators (V3), or neutralizing the zeros (V4), is negative. V3 − V1 is
  *negative*, −0.310 (−0.646, −0.021). Bot has no window zeros of its own (S1), so this acts through the other rows. With
  the seed spread above, bot's results here describe an unstable model more than a feature bot relies on. That is
  a description, not a registered reading.
- **brute_force:** no dependence on the window columns under V1 to V4 (all within ±0.01).
- **dos:** meets "both" by classification; the size is negligible.
- **Explicit cause helps (V2 − V4 positive):** for no family.

## 4. Why neutralization hurts (V5, V6)
Registered reading: **"both"** (V5 and V6 *negative*) for bot, brute_force and portscan; **"through training"**
for dos (V6 exactly 0).

Section 6.3 asks for the thresholds, to read V6. Mean threshold at 1% target FPR (model score):

| variant | bot | brute_force | dos | portscan |
|---|---|---|---|---|
| V0 reference | −3.533 | −3.573 | −3.600 | −3.772 |
| V5 neutralize_train | −1.696 | −1.697 | −3.155 | −0.982 |
| V6 neutralize_eval | −2.324 | −2.355 | −3.600 | −2.334 |

- With the zeros neutralized on one side only, benign validation rows score higher and the threshold rises steeply.
  Recall falls even for bot, which has no zeros. Under V6 the model is V0's, so bot's rows score exactly as
  before; only the threshold moved above them. Under V5 the model changes too.
- This explains Config B's bot drop under `neutralize_missing_markers`, the puzzle left open by S1. Under V4 both
  sides are neutralized and the drop is smaller (−0.339) and unstable across seeds.
- Realized FPR on the test rows rises too: 0.0162 under V6 and 0.0139 under V5 for bot's folds, against 0.0111
  for the reference.

## 5. Secondary views (section 6.3)
- **Deduplicated rows** (each distinct feature vector once), 1% FPR:
  - Reference: portscan 0.463, bot 0.918.
  - portscan V1 is still *negative*, −0.161 (−0.322, −0.037). But V3 − V1 is +0.014 (−0.068, 0.095),
    inconclusive.
  - So the cause indicators' recovery for portscan comes from flows that repeat many times in the raw rows. The raw
    test set has 230,833 portscan rows on average, the deduplicated one 1,539.
  - The cause dependence is real for the traffic as published. It is not shown for distinct scan flows.
- **Overlap-excluded rows:** identical to the raw view for bot and portscan in every contrast.
- **0.1% target FPR:**
  - Reference recall is 0 for bot and 0.036 for portscan, so almost every contrast there is near zero and
    inconclusive.
  - Exceptions: portscan V5 −0.035 and V3 − V1 −0.061, both *negative*, at recall levels too low to read.
- Full tables: `contrasts.csv` (3 views × 2 target FPRs × 32 contrasts), `results.csv` (realized FPR, PR-AUC,
  precision at 1% and 0.1% prevalence).

## 6. Limits
- One dataset, one capture; a sensitivity analysis, not a test of generalization.
- Five seeds; Wilcoxon cannot go below 0.0625. Bot's and portscan's seed spreads are large.
- A *negative* V1 shows a dependence, not that the feature is an artifact. Origin rests on S1's labels, partly
  general knowledge (S1 section 2).
- V5 and V6 were added after S1 (pre-registration section 3).
- The portscan reading depends on the view (section 5).
- S3a (original release) and S3b (CIC-DDoS2019) have not run; nothing here is independent validation.

## 7. Acceptance criteria status (plan section 6)
1. Meaning settled: met (S1).
2. Origin assessed: **largely met.**
   - portscan: the model relies on the zero's cause, traced to RST replies (behaviour), in the raw view.
   - bot: it relies on no window value of its own; its drops come through the threshold and an unstable model.
   - dos: the testbed values (S1) carry no measurable recall.
   - Open: why bot's model becomes unstable, and the small backward values (229 to 247).
3. Dependence measured: **met** (this note, approved 2026-12-20).
4. Decision recorded: **met** on 2026-12-20, after this note: keep, with guardrail (`docs/decisions/tcp-window-columns.md`).
5. Guardrail in place: not started.
6. Limits stated: section 6 here; S3 pending.

## 8. Output hashes (sha256), `results/shortcut_s2/`
```
82eee36bf312fbd6fec1cafe753a52d1cf865b65755f6337d3a094a4c84a8990  summary.json
b58a6ee89039c0fb4be94de96bf2bf2c5b021f9bc51a9d9dbd0f92547546b020  contrasts.csv
3823ed580c5a9210e969339f560e9de92f3b7bd2c97319f15e6f51442a66291f  readings.csv
f7d04ef4ea6fc9308d5303b2c699942b8d756fe7470a1ad5fb2a25ed40a8bfb7  results.csv
0db6c6f566cd64dc05fc43dc0160daa8a7fa75c78ceefe9d03038bbf9552c83c  thresholds.csv
281f54f9a4015ac55dc2de480ffc64223c7abf8816647e9bd245e15061013999  determinism.json
930327c623bebc6df5e7017fc3cd8f42d616c9518812ffe34ce8b1d402531dc2  compute_ledger.csv
```
