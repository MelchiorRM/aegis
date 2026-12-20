# Shortcut investigation plan: TCP window features on improved CICIDS2017

**Status: APPROVED by the owner on 2026-12-06, and S1 authorized to start.** Decision 3 (S3) was decided on
2026-12-19 (both), and S2 needs its own pre-registration and compute approval (section 7). Phase 2, step 2 of the approved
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
- **Verified 2026-12-19 (owner request).** The original statement, that no independent dataset with this schema
  exists without touching protected data, was **wrong**. One candidate exists (CIC-DDoS2019, below). Checked:
  - **Original CICIDS2017:** same capture, older extractor. Not independent. Confirmed.
  - **Other re-extractions of CICIDS2017** (for example LycoS-IDS2017, or the CNS 2022 relabelling): same capture.
    Not independent.
  - **UNSW-NB15:** `swin` and `dwin` hold only 0 or 255 in the local training file (95,395 and 79,935 rows of
    `swin`, with 1 row each of 31 and 232). They are not first-packet window sizes, so the semantics differ.
    Confirmed locally.
  - **CSE-CIC-IDS2018**, and its re-extractions (Improved CSE-CIC-IDS2018, LycoS-Unicas-IDS2018): the Phase 5
    capture. They stay closed until every compared configuration is frozen. Confirmed.
  - **CIC-DDoS2019 (new candidate):** a separate CIC capture from 2019 (January and March days). Its CSVs come
    from CICFlowMeter-V3 and include `Init_Win_bytes_forward` and `Init_Win_bytes_backward`. A PortScan was run
    on the testing day, though the published model excluded it from evaluation.
    - **Caveats:** same institute and tooling (partly independent, not a different organization); the older V3
      extractor, whose window and flow-termination behaviour may differ from the improved one; families mostly
      DDoS reflection (UDP); sources disagree on how much benign traffic is included; a known re-save fault (index
      column, rewritten timestamps). None of this has been checked on the files, which are not on disk.
    - It is not named in any Aegis pre-registration, so using it touches no protected data. Downloading and
      reading it needs owner approval.
- **Decided (owner, 2026-12-19): both.** S3 runs in two parts. Neither fits a model:
  - **S3a, cross-extractor check (original release, `data/cicids2017`, on disk).** The local files are the version
    without identifiers: no `Protocol`, no IPs, only a flow-level `RST Flag Count`, and -1 for an unobserved window.
    Per family: the share of -1, of 0 and of the S1 key values (1024, 29200, 8192 and the nmap probe values), and
    the share of zeros with an RST. Rows cannot be linked to the improved release, so the comparison is between
    distributions, not row by row. It checks the extractor, not independence.
  - **S3b, CIC-DDoS2019 descriptive pass.** The same measures as S1, where its columns allow. It needs the files
    first. UNB's download page asks for a registration form, which the owner fills in; Claude does not. Before
    anything is computed: the files' hashes, the column check and the known re-save fault.
  - **Fits** on CIC-DDoS2019, if S3b shows they make sense, only through a signed amendment to the S2
    pre-registration.
- **Options that were offered for decision 3:**
  1. **CIC-DDoS2019 as a partly independent check** of the portscan window dependence: first a descriptive S1-style
     pass (zero causes, nmap values, RST replies), and model fits only under S2's identity with an amendment.
  2. The cross-extractor check on the original release only, with independent validation open until Phase 5.
  3. Both.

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
3. S3: choose among the options in S3 (CIC-DDoS2019, the cross-extractor check, or both). The original wording was
   corrected on 2026-12-19, after verification found CIC-DDoS2019.
4. S2 needs its own pre-registration and compute approval later, after S1. Nothing in S2 runs before that.

**Recorded (owner, 2026-12-06):** 1, approved as written; 2, S1 starts on approval; 3, open; 4, unchanged.

**Recorded (owner, 2026-12-19):** S1 findings approved (`docs/shortcut-s1-findings.md`). S2 pre-registration to be
drafted (`docs/preregistration/shortcut_s2.md`). S3 to be verified: done above.

**Recorded (owner, 2026-12-19):** S2 decisions 1 to 3 approved; decision 3 of this plan: both (S3a and S3b). S2 pre-registration signed 2026-12-19T08:53:08Z (revision 2); implementation and compute not yet authorized.

**Recorded (owner, 2026-12-19):** S2 identity addendum signed for `f7b02bc4e5d4c21c` (2026-12-19T14:09:48Z); stage authorization 1 covers calibration only. Main and rerun need a separate authorization after the calibration result.

**Recorded (2026-12-19):** a calibration bug was fixed before any real-data fit (CPU per fit included the data load). The S2 identity is now `700c5d785267f742`; the signed addendum for `f7b02bc4e5d4c21c` is superseded and authorization 1 no longer applies. The new addendum awaits the owner's signature and a new calibration authorization.

**Recorded (owner, 2026-12-19):** identity addendum for `700c5d785267f742` signed 2026-12-19T15:48:07Z; stage authorization 2 covers calibration only, on the local machine (section 10 edited in place by the owner the same day; it first said a machine with more than 12 GB of RAM). Main and rerun need a separate authorization after the calibration result.

**Recorded (2026-12-19):** S2 calibration, main, rerun and report ran on the local machine (8.70 CPU-h; determinism and replication checks passed). Findings: `docs/shortcut-s2-findings.md`, approved by the owner on 2026-12-20.

**Recorded (owner, 2026-12-20):** S2 findings approved. Window columns decided (criterion 4): keep them as they are, with the window ablation as a guardrail in every standard evaluation and no median imputation of window zeros; revisit after S3 (`docs/decisions/tcp-window-columns.md`). The CIC-DDoS2019 archives (`CSV-01-12.zip`, `CSV-03-11.zip`) are downloaded.

**Recorded (2026-12-20):** S3a and S3b ran (no fits). CIC-DDoS2019 has no port-scan traffic, so portscan's window dependence has no independent test without protected data; S3 recommends no fits on CIC-DDoS2019. Findings: `docs/shortcut-s3-findings.md`, approved by the owner on 2026-12-20. The window decision stands after S3, with an added rule: no scoring across extractors without an explicit mapping of −1 and 0 (the S1 zero-cause categories).

**Recorded (2026-12-20):** guardrail built (criterion 5): `src/aegis/evaluation/window_guardrail.py` with `tests/test_window_guardrail.py` (ablation per family in the standard evaluation, no imputation of window zeros, encoding check and mapping). Closing note drafted: `docs/shortcut-investigation-closing.md`. Owner added two open items: seed instability under window treatments, and the origin of the backward values 229 to 247.

**Recorded (2026-12-21):** open items done. Seed instability: `docs/seed-instability-findings.md` (draft). Backward values 229 to 247: `docs/bwd-window-values-findings.md` (draft): a Linux host's scaled ACK window, and in the improved release the backward column is the last backward packet's window. Rule 5 of the decision record amended by the owner accordingly.

**Recorded (owner, 2026-12-21):** both follow-up notes approved after verification. Backward window = last backward packet (data test: a 0 comes with a backward RST in 99.99%; source at commit 9114097 unconditional); S1/S2 reinterpreted, numbers unchanged, cross-references added. Seed instability accepted as plausible for bot and portscan on this capture only; per-seed reporting with oracle recall adopted; tree count, seed count and threshold changes deferred to a separately registered experiment.

**Pending (owner, 2026-12-21):** add a per-seed table with oracle recall to the guardrail's output (`src/aegis/evaluation/window_guardrail.py`), to implement the adopted per-seed reporting. Not started; needs a notebook rebuild and the full test suite.
