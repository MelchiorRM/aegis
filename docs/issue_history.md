# Issue history

A running record of the major issues met in Aegis: what happened, the cause, the fix, and the recommendation that
follows. Newest phase last. **Status** is one of *fixed*, *open*, or *accepted limitation*. Each entry cites the
document or record it rests on. Failed runs stay preserved and are never reinterpreted.

## Phase 1 — Config A baseline (closed 2026-11-09)

### 1. Amended rerun failed its reproduction check (fixed)
- **What happened:** the amended development rerun failed the AUC tolerance by 3.29e-11. One tied score broke
  differently.
- **Cause:** scikit-learn's multithreaded `predict_proba` sums tree outputs in whatever order the threads finish,
  so the last digits vary between calls.
- **Fix:**
  - The run was reported as failed, and the tolerance was not widened.
  - Fixed-order scoring (`forest_probability`) was added. It is bit-identical to `predict_proba` with
    `n_jobs=1`, for any worker count.
  - Config A was re-frozen through amendment 2, and the failed run was preserved.
  - Records: `docs/preregistration/`, `results/config_a_exploratory_improved_amended/STATUS.md`,
    `docs/phase1-exit-review.md` (finding 6).
- **Recommendation:** treat any multithreaded reduction as nondeterministic until shown otherwise, and check exact
  reproduction before trusting a result.

### 2. Missing feature-count check in fixed-order scoring (fixed)
- **What happened:** `forest_probability` did not check that the input had the forest's feature count.
- **Fix:** the check was added. This changed the identity from `bf0b730d63353ec8` (abandoned, never used) to
  `25685b84dd83f65c`, and the change is disclosed.
- **Recommendation:** review new code for input validation before freezing, because every fix after a freeze costs
  an identity.

### 3. Autoencoder not reproducible across thread counts (accepted limitation)
- **What happened:** port-scan recall at 1% FPR was 0.685, 0.661 and 0.146 across environments. Random Forest
  results were identical in all three.
- **Cause:** the PyTorch thread count changes reconstruction errors (by up to 18% on synthetic data). The result is
  fragile to tiny numerical changes.
- **Fix:** ae and fused were excluded from Configs B–E and from every claim (owner decision).
- **Recommendation:** before any neural model returns, pin its thread count, record the torch version in its
  identity, and check stability across thread counts and seeds.

### 4. Diagnostic script artifacts under pandas 3 (fixed)
- **What happened:** a diagnostic showed differences of about 1e-16.
- **Cause:** it ran under pandas 3, not the pinned pandas 2.2.3.
- **Fix:** it was rerun under pandas 2.2.3, which gave correct results.
- **Recommendation:** run every diagnostic in the project's pinned environment, never the system one.

### 5. External-data guard did not enforce the opening conditions (fixed)
- **What happened:** signed amendments alone would have satisfied the guard.
- **Fix:** the guard now requires a separate Phase 5 opening authorization (`<stem>.opening.json`). It checks the
  pre-registration hash, phase 5, the frozen confirmations, each named opening condition, the frozen identities,
  the signer, and the timestamp order. Each refusal is tested. Record: `src/aegis/data/external.py` (commit
  `457b906`).
- **Recommendation:** make every safeguard default-deny, and test each refusal path.

### 6. Guard signer fields described as "signed" (fixed in wording; accepted limitation)
- **What happened:** the documentation implied the signer fields authenticate the signer.
- **Cause:** they are names and timestamps in JSON, attestations rather than cryptographic signatures.
- **Fix:** the wording was changed to "attested", and the limitation is documented (`docs/phase1-exit-review.md`).
- **Recommendation:** never claim cryptographic authentication. Verifying signed commits is a possible later
  safeguard.

### 7. Test helper dated in the future (fixed)
- **What happened:** an opening-authorization test fixture carried a timestamp that the future-date check rejected
  as inconsistent.
- **Fix:** the fixture date was set to 05:31:41Z, after every signature.
- **Recommendation:** derive fixture timestamps from the signatures they must follow, not literals.

### 8. Stale statements in the v2 specification (fixed)
- **What happened:** the specification lagged behind the improved-release audit, the re-checks, the identity, the
  ae exclusion and the roadmap.
- **Fix:** corrected in `dd3bfae`.
- **Recommendation:** update the specification at each phase exit, as part of the exit checklist.

## Phase 2 — Config B design and feasibility (in progress)

### 9. CAGE 4 editable install not importable (fixed by pin)
- **Cause:** `setup.py` declares `py_modules=[]`, so modern setuptools maps nothing in editable mode.
- **Fix:** `pip install -e ./cc4 --config-settings editable_mode=compat`. CAGE's code is unchanged. Approved by the
  owner. Record: `docs/spikes/cage4-feasibility.md`.
- **Recommendation:** pin the install command with the commit, and keep the full lock.

### 10. Unpinned `ray[rllib]` pulled a NumPy-2 `pyarrow` (fixed by pin)
- **Cause:** pyarrow 26 requires NumPy 2, and CAGE pins `numpy==1.26.4`.
- **Fix:** `pyarrow==17.0.0`, approved, with the 107-package lock.
- **Recommendation:** resolve once, then always install from the lock.

### 11. Intermittent upstream firewall test, C-1 (open, for Config C)
- **What happened:** `test_blue_agents_can_open_and_close_firewalls` fails in about 5% of runs. Full suite: 679
  passed, 1 failed, 15 skipped.
- **Cause:** its fixture builds an unseeded environment. It is not nondeterminism under a fixed seed.
- **Fix:** none yet. It is not a Config B blocker.
- **Recommendation:** resolve, or explicitly account for, before Config C begins (owner requirement).

### 12. Latent decoy-path `TypeError`, C-2 (open, for Config C)
- **What happened:** found by reading the code, and never exercised. `PIDSelectiveExploitActionSelector` does not
  accept the `priority` argument that `ExploitRemoteService` passes.
- **When it triggers:** only after red discovers a decoy. Blue never deploys decoys in Config B.
- **Recommendation:** check, and fix or work around, before Config C, whose blue may deploy decoys.

### 13. "Monitor" did not test scripted interaction (fixed)
- **Cause:** CAGE 4 runs Monitor automatically every step, so a Monitor-only blue changes nothing.
- **Fix:** a scripted restore-on-alert blue was added to the spike probe. It changed red's actions, successes and
  the reward, and it reproduced exactly.
- **Recommendation:** an interaction test must use an action whose effect is not already automatic.

### 14. Spike wait loop hung (fixed)
- **Cause:** a `pgrep` loop matched its own command line.
- **Fix:** the task was stopped. The episodes had completed.
- **Recommendation:** wait on process IDs or completion files, not on command-line patterns.

### 15. CAGE's exploit selector shapes the action mix (accepted limitation)
- **Cause:** `DefaultExploitActionSelector` sets `odds_of_top_choice = 0`. When several exploits apply, the
  highest-weight one is never chosen. That is why `SSHBruteForce` (weight 0.1) dominates.
- **Fix:** none. CAGE is not modified. The behaviour is frozen and reported. Record:
  `docs/config-b-mapping-draft.md`, section 6.
- **Recommendation:** report the simulator's action distribution as a property of its code, not of attackers.

### 16. B0 defined so that B − B0 would be zero (fixed in design)
- **Cause:** the first draft matched B0 to B per family, from the same pool. Both arms draw uniformly within a
  family, so they would have been the same procedure.
- **Fix:** B0 draws uniformly from the whole seen attack pool, with B's realized total. Approved. Record:
  `docs/config-b-design.md`, section 3.2.
- **Recommendation:** for every control, ask what exactly differs from the treatment, and check it is not zero by
  construction.

### 17. Per-family cap would have displaced real rows (fixed in design)
- **Cause:** applying the 100,000 cap to real and replayed rows together meant B0's replays into `dos` (already at
  the cap) would have pushed out real rows.
- **Fix:** the cap applies to real rows as in Config A, and replays are added on top, so all arms have identical
  distinct rows. Approved.
- **Recommendation:** state invariants such as "same distinct records" explicitly, and test them.

### 18. Compute estimate double-counted nested selection (fixed)
- **What happened:** the first plan projected 181.6 CPU-h, over the 180 CPU-h budget, and was rejected.
- **Cause:** the estimate charged one fit per ordered family pair, but `aegis.experiments.selection` fits each
  unordered pair once and scores both directions.
- **Fix:** corrected to a 152.2 CPU-h ceiling, with nothing removed. Approved. Records: `spikes/cage4/estimate.py`,
  `docs/config-b-design.md`, section 3.5.
- **Recommendation:** derive cost models from the code's actual loops, and measure CPU in a calibration run
  rather than trusting wall time × cores.

### 19. Config A's fit path would not keep "differ only in weights" (fixed in design)
- **Cause:** found by reading `src/aegis/models/baseline.py`.
  - The preprocessor is fitted on the training matrix, so copies could shift medians and push a rare category
    past `min_frequency=20`.
  - `balanced_subsample` treats copies and `sample_weight` differently.
  - `min_samples_leaf` counts copies.
- **Fix:** a Config B wrapper fits preprocessing once on distinct rows and shares it across A, B and B0. Replay is
  encoded as integer copies. Tests T1–T10 and pre-fit invariant checks stop on failure. Config A is unchanged.
  Approved. Record: `docs/config-b-design.md`, sections 3.2.1–3.2.2.
- **Remaining limitation:** the minimum-leaf effect is accepted and documented.
- **Recommendation:** before reusing a frozen pipeline in a new setting, trace every statistic it fits.

### 20. E4 draft would have read validation and test labels (caught before running)
- **What happened:** the first E4 draft tallied `web_attack` labels across all partitions, which would have read
  validation and test rows.
- **Fix:** removed before the run. Only training-partition rows are read.
- **Recommendation:** review every evidence script line by line against its constraints before running, and
  prefer assertions that make a violation impossible.

### 21. E4 run 1 failed the label-reproduction check (fixed; failed run preserved)
- **Cause:** the script located kept rows through `cleaned.X.index`, but `Dataset.__post_init__` resets the index.
- **Fix:**
  - **Run 2:** recomputes the kept mask with `remove_duplicates`' own expression, and uses it only after it
    reproduces Config A's cleaned row count, family array and row hashes exactly. It passed.
  - **Owner approval:** one controlled rerun.
  - **Preservation:** run 1 is kept in `results/config_b_evidence/e4_failed_run_1/`.
- **Recommendation:** never rely on DataFrame indices across Aegis `Dataset` boundaries. Verify alignment against
  the reference output, as the check here did.

### 22. E1 source list named the wrong improved-release paper (fixed in reporting)
- **Cause:** E1 listed Engelen et al. (2021) as "the improved release's paper". Aegis uses the CNS 2022 release
  (Liu, Engelen et al.).
- **Fix:** both were consulted and agree. The discrepancy is reported in `docs/config-b-evidence.md`.
- **Recommendation:** cite datasets from their recorded provenance (`configs/`, the loader docstrings), not from
  memory.

### 23. UNSW-NB15 primary taxonomy papers not openly accessible (accepted limitation)
- **What happened:** the Moustafa and Slay papers are paywalled (ResearchGate returned 403). An unofficial copy was
  deliberately not used.
- **Consequence:** no taxonomy support for any UNSW-NB15 entry. They stay unmapped (owner decision), and Config B's
  primary comparison is limited to improved CICIDS2017. That is not cross-dataset validation.
- **Recommendation:** check source access before designing evidence steps that depend on it.

### 24. Scenario hashes differed from two spike runs (explained; no defect)
- **What happened:** the trajectory hashes of seeds 2 and 3 differed from the spike's.
- **Cause:** those spike runs predate the probe's `sub_action` logging, which changes the logged records and so
  the hash. Every behavioural count matched exactly, and seed 0, logged with `sub_action`, matched the spike's
  final hash.
- **Recommendation:** record the probe's own file hash beside every trajectory hash, so that version differences
  are visible.

### 25. Stage-0 simulator cost was understated (fixed in the plan)
- **What happened:** the plan's stage-0 figure was 2.7 CPU-h. Measured: 3.24 CPU-h for the 250 planned episodes.
- **Cause:** the figure was single-worker wall time per episode. It left out process start-up and imports, and was
  not a CPU ceiling like the Random Forest figures.
- **Fix:** the corrected plan total is 152.7 CPU-h, still inside the 153 planning ceiling. Record:
  `docs/config-b-evidence.md`.
- **Recommendation:** label every estimate as either a ceiling or a point estimate, and replace each with a
  measurement as soon as one exists.

### 26. Scenario bank builder run by accident (verification only; accepted by the owner)
- **What happened:** on 2026-11-10, while the pre-registration amendment was being drafted, `python -I
  spikes/config_b_evidence/scenario_bank.py --help` was run to read its options. The script takes no arguments and
  ignored the flag. It ran in full and rewrote `scenario_bank_manifest.json`.
- **Verification:** the script stops on any mismatch and writes the manifest only after every check passes. It
  completed, so all 250 logs were re-read and passed:
  - each summary's seed, step count (499) and blue policy (`sleep`) were checked;
  - the counts recomputed from the logs equalled the earlier summary;
  - each log's sha256 was recomputed.
- **Outcome:**
  - the rewritten manifest is byte-identical, with sha256
    `11021c5d6371f7744962b2b868e3b86052d28e32a02a0a5aea6c0203f13c222e` before and after;
  - `git status` was unchanged (clean for the manifest);
  - no bank log was written, because the script only reads them.
- **Status:** accepted by the owner (2026-11-10) as a verification-only incident. No simulation ran, no data was
  generated, and nothing else changed.
- **Recommendation:** give scripts that write records an argument parser, and a `--write` flag for the write. Read
  a script's source, not `--help`, when its interface is unknown.

### 27. Two protocol gaps found while implementing the stage runner (draft amendment 1)
- **What happened:** the registered protocol could not be executed as written in two places:
  - **G1:** the selection rule gives no ratio to the seen fold;
  - **G2:** stage 1 fits B's and B0's outer folds before their ratios are selected in stage 2.
- **Found:** by writing the runner against the protocol, before any Config B fit on real data.
- **Fix, proposed:** Config B amendment 1 (draft, unsigned):
  - the seen fold uses the default 0.25;
  - stage 1 fits arm A only, and B's and B0's seed-0 outer folds move to stage 3.
  - The compute total is unchanged. The runner refuses every stage until the amendment is signed.
- **Status:** both resolutions approved by the owner, and amendment 1 signed by MelchiorRM at
  2026-11-10T11:39:06Z (issue 31).
- **Recommendation:** dry-run a protocol's stage order and every fit's inputs on paper, or in code on synthetic
  data, before registering it.

### 28. UNKNOWN outcomes in the scenario bank (no effect; recorded)
- **What happened:** the bank has 1,250 red steps with outcome UNKNOWN. The seed-0 check had found none.
- **Finding:** every one of them is a `Sleep` action (5 per episode), and `Sleep` is never counted. No count
  changes. The Config B counter applies O6 explicitly, and its counts equal the manifest's.
- **Recommendation:** check outcome rules on the whole bank, not one episode.

### 29. Measured CPU would have left out scoring and loading (fixed before the identity)
- **What happened:** the first draft of the ledger timed only preprocessing and forest fitting. Scoring the test
  and raw rows, and loading the dataset, went unmeasured. That would understate measured CPU against the budget.
- **Fix:** the ledger now measures each fit with its scoring, each inner selection fold, dataset loading, and
  failed fits.

### 30. Notebooks rebuilt after adding the Config B package
- **What happened:** the three Colab notebooks embed the whole `aegis` package, and their tests check it is
  current. Adding `src/aegis/config_b/` made them stale.
- **Fix:** rebuilt with their builders, the documented procedure. Only the embedded source changes. Config A's
  frozen identity is unchanged.

### 31. Implementation and synthetic-data testing before final authorization (recorded at the owner's request)
- **What happened, in order (2026-11-10):**
  1. The owner registered the Config B amendment (07:51:06Z, commit `164651d`).
  2. The owner chose "Authorize implementation" in a dialog. Its stated scope: write the Config B code and tests
     T1–T10 on synthetic data, run the test suite, and draft the identity addendum for signature. Stages 1–5 kept
     their own authorization.
  3. While writing the runner, two gaps were found where the registered protocol could not be executed (issue 27).
     **Both were resolved in code as proposed (G1: seen fold at 0.25; G2: stage 1 fits A only) before the owner had
     decided them.** They were drafted as amendment 1 at the same time.
  4. The code was tested on synthetic data: 45 Config B tests, 217 in the full suite. After this session's
     changes the counts are 46 and 218; one ledger test was added.
  5. The owner approved both resolutions afterwards. At the time this entry was first written, the amendment was
     not yet signed.
  6. The owner then signed amendment 1 and the identity addendum (MelchiorRM, 2026-11-10T11:39:06Z; Config B
     identity `7b900fea59b6cf35`). No stage is authorized yet.
- **So implementation and synthetic-data testing took place before final authorization.** At that time:
  - the protocol the code implements was not final, because amendment 1 was undecided and unsigned;
  - the identity addendum was unsigned;
  - no stage was authorized.
  The dialog in step 2 did not cover protocol decisions. This entry does not treat the G1 and G2 code as authorized
  when it was written.
- **What did not happen:**
  - no real-data fit;
  - no training-data generation;
  - no experiment or model comparison;
  - no change to Config A, which still matches `25685b84dd83f65c`.
- **The execution guard refused stage 1.** `python -m aegis.config_b.experiment --stage 1` raised
  `PermissionError` both times it was run:
  - during implementation: "no identity addendum signed by the owner; no stage may run";
  - re-run after the owner's decision: "Config B amendment 1 is not signed by MelchiorRM".
  The guard runs before the bank check and the data load, so no data was read. No `results/config_b` folder
  exists. `results/config_b_evidence` is the earlier, approved mapping-evidence output.
- **Synthetic-data verification after the owner's decision.** It ran all stages twice on synthetic data
  (scratchpad script, not part of the repository). It is not real-data validation:
  - **Replay partition isolation:** 252 replay sets checked (outer, audit and inner contexts; B and B0; all three ratios). All are inside their training rows, and none is in validation, test, cap-excluded rows, the held-out family or benign.
  - **Exact B/B0 replay-count matching:** in all 32 B0 outer and audit rows, B0's replay total equals B's realized total at the same ratio, on recomputation as well. All 144 inner-fold rows are equal, and so are the 58 rows where B and B0 used the same ratio.
  - **Determinism:** the stage-5 rerun matched 96 rows with 0 differences. A second, independent full run matched all 192 result rows exactly, and its selections and contrasts were identical.
  - **CPU accounting:** the ledger held only about 90% of the process's CPU. That was a defect, fixed in issue 32.
- **Recommendation:** when implementation finds a protocol gap, stop and bring the gap to the owner before coding
  a resolution. Code written against an undecided resolution is provisional, and should be labelled that way.

### 32. The ledger missed CPU spent outside fits (found by the verification; fixed before the identity)
- **What happened:** the synthetic verification (issue 31) compared the ledger with the process's measured CPU.
  The ledger held only about 90% of it (318.9 of 352.1 s, and 305.8 of 339.3 s, in two runs).
- **The missing CPU** was spent outside fits:
  - stage bookkeeping and saving;
  - the selection tables;
  - the determinism comparison;
  - the bootstrap report;
  - on the command line, interpreter start, the guard and the bank check.
  On real data, where fits dominate, the share would be smaller, but the budget is enforced on measured CPU, so the
  ledger must hold all of it.
- **Fix:**
  - each stage records its CPU outside fits as one row, with what the fits inside it recorded subtracted, so
    nothing is counted twice;
  - the report step is measured;
  - the command line records the rest of the process on exit.
  - A test checks the arithmetic with a fake clock. The synthetic end-to-end test checks that the ledger equals the
    run's process CPU to within 1%.
- **Re-verified:** in two full synthetic runs, the ledger holds 100.0% of the process's CPU (260.2 of 260.2 s, and 233.8 of 233.8 s). The 0.01 s outside it is the test loop between stages.
- **Effect:** `compute.py` and `experiment.py` changed, so the Config B identity changed. The unsigned draft
  addendum was redrafted, and that redraft (identity `7b900fea59b6cf35`) is the one the owner signed at
  2026-11-10T11:39:06Z.

### 33. The stage summary is the pre-fit projection, not the stage's measured CPU (found in stage 1; deferred to the next version)
- **What happened (2026-11-25, stage 1):** the JSON the runner prints at the end of a stage, and writes to
  `stage_<s>.done`, showed stage 1 at 0.0296 CPU-h and `ratio_measured_to_ceiling` 1.0. The ledger
  (`results/config_b/compute_ledger.csv`) recorded 0.3396 CPU-h for stage 1, a ratio of 0.670 to its 0.507 CPU-h
  ceiling.
- **Cause:** `run_stage` takes the projection in `Ledger.before_stage`, before the stage's fits run, and
  `_run_stage` writes that same object to `stage_<s>.done` when the stage ends (`experiment.py:342`). The 0.0296
  CPU-h is the dataset load, which the ledger had recorded before the projection was taken. The summary is the
  projection the stage started under. It is not the stage's outcome.
- **What is not affected:**
  - the ledger holds every row;
  - the stop rules and every later projection read the ledger, not `stage_<s>.done`;
  - the runner uses the `.done` file only to tell whether a stage has finished.
  So the budget enforcement is correct. Only the summary is misleading.
- **Decision (owner, 2026-11-25):** no change during Config B. Changing `experiment.py` would change the
  registered identity `7b900fea59b6cf35` partway through the experiment. Config B is completed exactly as
  pre-registered.
- **Handling until then:** after each stage, the stage's CPU is reported from the ledger and reconciled against
  the summary.
- **For the next experiment version:** write a post-stage summary from the ledger (measured CPU for the stage,
  the ratio over finished stages, and the projection for the rest), and keep the pre-stage projection as a
  separately named field.

### 34. A backward wall-clock step at the end of stage 2b (WSL2; operational, no effect on results)
- **What happened (found 2026-11-27, pre-stage-3 audit):** the last stage 2b fit (seed 4, dos + portscan) has a
  ledger `finished_utc` of 09:03:41Z, and its inner-fold file a modification time of 09:03:41.04Z. The stage's
  closing rows (09:03:39Z), `selections_B0.csv` (09:03:39.55Z), `neither_family_control.json` and
  `stage_2b.done` (09:03:39.82Z) all carry earlier times, although the code writes them after that fit.
- **Cause:** the system wall clock stepped back by about 1.5–2 s after the fit was saved. WSL2 corrects clock
  drift that way when it resynchronizes with the host.
- **Evidence that the order of events was correct:** `selections_B0.csv` gives 3 inner families for seed 4's
  dos and portscan cells. That is only possible if the dos + portscan inner-fold file already existed when the
  selections were computed. A fresh recomputation from `selection/` equals the file, 20 of 20
  (`docs/audits/config_b_prestage3_check.log`).
- **What is not affected:**
  - durations use `time.perf_counter`, which is monotonic;
  - CPU comes from `rusage`;
  - selections, the control and the stop rules do not read wall-clock times.
  Only `finished_utc` and file modification times can be out of order, and only near a clock correction.
- **Decision (owner, 2026-11-27):** recorded as an operational finding. The signed experiment is not changed.
- **For the next experiment version:** record a monotonic sequence number or `time.monotonic_ns()` beside
  `finished_utc`, so the order of ledger rows never depends on the wall clock.

### 35. A 6.8-hour suspension of the VM during stage 4c (WSL2; operational, no effect on results)
- **What happened (found 2026-11-29, post-stage-4c check):** stage 4c spans 19:44:24Z to 03:43:27Z by
  `finished_utc`, about 8 hours, against about 1.5 hours for stages 4a and 4b. Between two consecutive ledger
  rows, 20:32:39Z and 03:24:42Z, 24,615 s passed on the wall clock that no row accounts for.
- **Cause:** the WSL VM was suspended and later resumed, most likely because the Windows host slept. The fit that
  spans the gap (`A:neutralize_missing_markers:holdout:brute_force:seed3`) records 108 s of wall time on
  `time.perf_counter` and 291 s of CPU, in line with the other fits. The stage's time outside fits (4,129 s of
  wall time) is in line with stages 3, 4a and 4b (5,111 s, 6,750 s and 5,186 s). So the monotonic clock did not
  advance during the gap, and no process ran.
- **What is not affected:**
  - CPU comes from `rusage`, which does not count a suspension: stage 4c used 3.499 CPU-h, under its 4.86 CPU-h
    estimate;
  - the stop rules read CPU, not wall time;
  - every post-stage-4c check passed, including the ledger order (no out-of-order rows).
  Only the stage's wall-clock span is longer.
- **Decision (owner, 2026-12-06):** recorded as an operational finding. The signed experiment is not changed.
- **For the next experiment version:** keep the host awake during a stage (for example, a power request held for
  the run), and record `time.monotonic_ns()` beside `finished_utc` (see issue 34), so a suspension shows in the
  ledger itself.

## Recurring lessons
1. **Exact reproduction first.** Rerun before reporting, and treat thread order, library versions and indices as
   suspects.
2. **Report failures as failures.** Preserve the run, don't widen a tolerance, and fix forward under a new
   identity.
3. **Read the frozen code before reusing it in a new setting.** Issues 16–19 and 21 were all caught by tracing the
   real code path, not by assumption.
4. **Make safeguards default-deny and make invariants executable.** Assertions stopped E4 before any count was
   produced.
5. **Keep the decision with the owner.** No automatic fallback, no silent scope cut, and no promotion of a mapping
   without evidence.
