# Shortcut investigation S3: findings on independent and cross-extractor data

**Status: APPROVED by the owner on 2026-12-20.** S3a and S3b are complete. Stage S3 of
`docs/shortcut-investigation-plan.md` (decided by the owner on 2026-12-19: both parts). No model was fitted.

## S3a. Cross-extractor check: original vs improved CICIDS2017
Both releases come from the same capture: the original through the first CICFlowMeter, the improved through the
fixed one (CNS 2022, relabelled). **This checks the extractor and the labels, not independence.** Rows cannot be
linked across releases, so every comparison is between per-family distributions.

- Script: `analysis/shortcut_investigation/s3a_cross_extractor.py`
  (sha256 `1d97b28f5f5b7cca3cb7924387e043653fd550dea407715fae508c327bd665ea`). Output `results/shortcut_s3a/`
  (git-ignored); hashes at the end. Run time 2.5 min, 2.6 GB peak.
- Rows:
  - **Original:** 2,830,743 rows as `load_cicids2017` loads them; 2,199,163 after Config A's duplicate rule, with
    83,116 rows conflicting.
  - **Improved:** the 2,087,997 primary rows as Config A loads them; 1,705,736 cleaned, which equals S1, a check
    that the rule was reproduced.
  - Cleaned rows apply the rule to the features without the destination port, as Config A does. Shares below are
    of cleaned rows unless marked raw.
- Measures use only columns both releases have. The original has no `Protocol`, no IPs and no direction-specific
  RST column.

### 1. What each extractor writes when there is no window
| | original | improved |
|---|---|---|
| port 53 (DNS, non-TCP proxy), both directions | −1 in 100% of rows | 0 in 100% of rows |
| window 0 with no packets in that direction | 0 rows in every family | 28 forward and 5,692 backward rows (benign, S1) |
| −1 with packets in that direction | benign backward 47.6% | never (no −1 at all) |

- **The original writes −1 for any flow without a recorded window:** non-TCP and unobserved alike. The plan said
  "−1 for an unobserved window"; that was incomplete.
- **So a 0 in the original is always a TCP real zero.** The improved release writes 0 for all three causes,
  which is why S1 had to separate them with `Protocol` and packet counts.

### 2. Backward real zeros by family, and the RST check
Share of cleaned rows with backward window 0 and backward packets (original: always a real zero; improved:
includes non-TCP rows, which only affects benign):

| family | original | improved |
|---|---|---|
| portscan | 33.2% (614 rows) | 70.2% (5,405) |
| brute_force | 20.8% (1,900) | 57.0% (3,952) |
| bot | **35.0% (490)** | **0** |
| dos | 0.7% (2,211) | 0.9% (2,316) |

- **The RST explanation cannot be checked on the original.** Its `RST Flag Count` is 0 on every one of these rows,
  and on all but 0.1% of benign rows with a positive backward window. In the improved release the same flow-level
  count is set on 98% of portscan's and 100% of brute_force's and dos's backward real zeros, as S1 found with the
  direction-specific column.
- **Bot has backward zeros in the original release but none in the improved one.** The bot rows differ between
  releases (1,401 cleaned in the original, 736 in the improved), so this is at least partly a labelling
  difference. The original's bot is the case S2 could not test.

### 3. Portscan: same values, different labels
- **The values are the same:**
  - forward: 1024 and 29200, in both releases;
  - backward: 0, 28960 and 29200, in both releases.
  - The proportions differ: forward 1024 is 67% of improved portscan and 32% of original portscan.
- **The window pair no longer identifies portscan in the original:** near-pure coverage drops from 72.7% to 0.1%.
- **The reason is the labels, not the values.** Forward 1024 with backward 0 is nmap's probe answered by a
  closed port's RST (S1):

| pair (fwd, bwd) | original | improved |
|---|---|---|
| (1024, 0) | benign 5,180 / portscan 109 | portscan 4,636 / benign 7 |
| (29200, 28960) | benign 6,707 / web_attack 1,818 / dos 563 / portscan 484 | portscan 474 / dos 232 / benign 115 |
| (29200, 0) | dos 1,809 / benign 1,604 / portscan 472 | benign 9,506 / brute_force 3,952 / dos 2,240 / portscan 257 |

- The 5,180 benign rows on (1024, 0) in the original are most likely scan probes that the original labelled
  benign and the improved release relabelled. The rows cannot be linked across releases, so this cannot be confirmed.
- **Reading:** the extractors agree on what a scan probe's windows look like. What the model can learn from them
  depends on the labels, and the improved release's labels make the pair a clean portscan signal.

### 4. dos: the forward window depends on the extractor
- **Improved:** forward 29200 is 62.8% of dos and 8192 is 35.4%: the Linux and Windows attacker defaults (S1).
- **Original:** spread over 256 (21.7%), 0 (18.3%), 8192 (18.0%), 251 (17.5%), 274 (13.1%) and 29200 (9.3%).
- **Backward agrees:** 235 and 229 lead in both releases.
- **Effect on distinctiveness:** near-pure coverage drops from 98.8% to 73.1%.
- **A likely cause** is flow segmentation: the original extractor splits long connections, so a later "flow" starts
  mid-connection and its "initial" window is not the SYN's. This is consistent with the improved release's fixes,
  but is not verified here.
- So **"initial window" is not a stable quantity across extractors** for long-lived attack traffic, while a
  scan's short connections keep their values.

### 5. Other families (near-pure coverage, original → improved)
benign 97.2% → 98.3%; bot 5.1% → 0.1%; brute_force 2.4% → 0%; infiltration 75.0% → 83.3%; heartbleed 27.3% → 0%;
web_attack 4.2% → 34.6% (2,143 → 104 cleaned rows: mostly relabelled).

### 6. What S3a adds to the open criteria
- **Origin (criterion 2):** portscan's window values are stable across extractors. Its dependence in S2 rests on
  the improved labels, and the backward zero cannot be traced to RST in the original. dos's forward values
  depend on the extractor.
- **Limits (criterion 6):** same capture, so nothing here is independent validation. Every statement about why
  labels differ is a hypothesis, because rows cannot be linked.
- **For the decision record (revisit after S3):**
  - Nothing here argues for dropping the columns.
  - It does show that window-based results do not transfer between extractors as they are: a model trained on
    one release reads −1 and 0 differently from the other.

### Output hashes (sha256), `results/shortcut_s3a/`
```
de54e499a33d6ccc461054da19d528c7acfd520ab30fc7001b455674a5b25ea5  summary.json
544108ba7138c0e615bc9ceed78fd4df8c96b206521d99ed879c3c962e37a0cb  window_classes.csv
5fab0e32d8027ac5cb9af462bfa267d67f19e0a96295bfd6e59796133095c4ce  key_values.csv
9be790297f21862798f0a41a33385df983b62e49ad813c4b16d005af0691c672  rst_on_bwd.csv
dbfa78bc32cf89e5f8a63286cac5d93f99a787373ed145499b0319ce6ab6890f  dns_proxy.csv
3abf8c8a0ab63c764cd61f77636f0955f74ac7887b856cabac62c604712fff1f  near_pure_coverage.csv
c8dfa16d2db30ee923e212cafcf1e1b5b3921c5df0fd9fa253abeb8ea5c38d29  top_values.csv
4d730b3f6ec1e61f907a9990e7e9ac8924d1a7be17d13c5052d5f44de02c9dd2  portscan_pairs_shared.csv
```

## S3b. CIC-DDoS2019 descriptive pass
A separate 2019 capture by the same institute and tooling (CICFlowMeter-V3): partly independent. No model fitted.

- Script: `analysis/shortcut_investigation/s3b_ddos2019_descriptive.py`
  (sha256 `573f91ad0fe974bcd5a1a61eb4c1560d67a4ddfbd9a70289498a47d136e62021`). Output `results/shortcut_s3b/`
  (git-ignored); hashes at the end. Run time 24 min, 6.3 GB peak (some swap), on the local machine.
- **Archives** (downloaded by the owner from UNB; `unzip -t`: no errors; extracted to `data/cic_ddos2019/`,
  git-ignored; per-file sha256 in `summary.json`):
  - `CSV-01-12.zip`: 2,330,434,641 bytes, sha256 `d5224f73b59f2be783b620bc7046f4bf467c1fe226cfdbc036359ab40f32930d`,
    11 CSVs, 22.3 GB.
  - `CSV-03-11.zip`: 918,815,761 bytes, sha256 `a81d8ce59a819d13e6bfea4e4812d6d144d0572b6d2c42d8e0c0a8cf1c26c263`,
    7 CSVs, 8.7 GB, plus a LibreOffice lock file, `.~lock.UDPLag.csv#` (ignored).

### 1. Pre-checks (before any measure)
- **Columns:** the same 88 columns in all 18 files; every needed column is present: both windows, both packet
  counts, `Protocol`, `RST Flag Count` (flow-level only), `Destination Port`, `Label`. 78 feature columns after
  the identifiers.
- **The re-save fault is present:**
  - **Index column:** every file starts with `Unnamed: 0`, a pandas index. It is excluded from the features.
  - **Timestamps:** they read 2018-12-01 (folder `01-12`) and 2018-11-03 (folder `03-11`). Day and month are
    swapped and the year is 2018, not 2019. Each file covers one contiguous time slot.
- **Rows:** 70,427,637 raw, of which 9,513,603 are distinct by Config A's rule. **48,910,176 rows (69%) have a
  feature vector that appears under more than one label**, so the rule drops them as conflicting.
- **Labels:** 19. A file holds its own attack label plus BENIGN, with a few exceptions:
  - `03-11/UDPLag.csv` holds 606,749 Syn rows, 112,475 UDP rows and 1,873 UDPLag rows;
  - `03-11/LDAP.csv` holds 202,919 NetBIOS rows;
  - `01-12/UDPLag.csv` uses the label `UDP-lag`.

### 2. The finding that limits S3b: no port-scan traffic
- **No label is a port scan.** The only scan-like name, `Portmap`, is a portmapper reflection attack: 0.3% TCP.
  The PortScan said to have run on the testing day is not in these CSVs.
- **The reflection attacks have no TCP window at all:** every DrDoS_* label, LDAP, MSSQL, NetBIOS, UDP and TFTP.
  Under 1% of their rows are TCP.
- **So S3b cannot test S2's portscan dependence** (the RST zero) on independent data.
- **Only four labels carry TCP windows:** Syn (99.9% TCP), UDP-lag (86.6%), WebDDoS (100%) and BENIGN (64.6%).

### 3. What CICFlowMeter-V3 writes
Distinct rows, share of each label's rows (backward):

| label | −1, not TCP | −1, TCP with no backward packet | 0, TCP with backward packets | positive |
|---|---|---|---|---|
| BENIGN | 39.1% | 11.9% | 3.1% | 45.8% |
| Syn | 0.0% | 28.6% | **71.0%** | 0.3% |
| UDP-lag | 15.7% | 62.8% | 21.2% | 0.3% |
| WebDDoS | 0 | 0.9% | 0 | 99.1% |

- **Like the original CICIDS2017 release (S3a), V3 writes −1 for any flow without a window,** both non-TCP and
  unobserved, and 0 only for a real zero. The improved CICIDS2017 writes 0 for all three. The same physical flow
  gets different values across these extractors.
- **RST:** the flow-level count is set on 30.4% of BENIGN's backward real zeros, and on none of Syn's 481,756
  or UDP-lag's 16,387. Syn's real zeros are mostly the victim's reply to a spoofed SYN. Whether V3 counts
  RST reliably cannot be decided here: S3a found the same counter at 0 on every attack zero in the original
  release. The RST explanation stays tested only on the improved release.

### 4. A tool fingerprint, as with nmap
- **Syn:** forward window **5840 in 99.4%** of its TCP rows; the pair (5840, 0) makes 70.8% of Syn's rows
  near-pure.
- **UDP-lag:** forward **5840 in 99.5%**, the same tool's SYN packets, but mostly unanswered (backward −1 in
  74.4%). Its near-pure coverage is 0, because its pairs are shared with Syn.
- **WebDDoS:** forward 65535 in 65.3%.
- **BENIGN:** spread out (8192 22.1%, 29200 6.6%, 64240 5.6%); 59.2% near-pure.
- **Reading:** a generating tool's fixed initial window identifies its traffic here too, in a separate capture.
  That is the general risk behind portscan's 1024 (nmap) and dos's 29200/8192 (testbed hosts) in CICIDS2017.
  5840 is an older Linux default window. Whether it comes from the attack tool or from the attacking host's
  stack is not established here, so "tool" above means the attack's generator, tool or host.

### 5. Labels: the fits the plan allows would not make sense yet
- **Labels conflict:** 69% of rows conflict across labels, and UDP-lag's TCP rows look like the Syn tool's
  traffic. Labels here follow the attack schedule (file and time slot), not the flow.
- **No portscan:** the family S2 found window-dependent has no traffic here, so a fit could not test it.
- **Recommendation:** no amendment for fits on CIC-DDoS2019. S3b stays descriptive.

### 6. What S3 adds to the open criteria
- **Origin (criterion 2):**
  - Across three extractors, the window encodings differ (0 vs −1). Values from short tool-generated connections
    are stable and identify the tool: nmap 1024 in both CICIDS2017 releases, 5840 in CIC-DDoS2019.
  - Values from long connections depend on the extractor (S3a, dos).
  - The RST explanation of portscan's zero holds only where the RST column is trustworthy (the improved release).
- **Limits (criterion 6):**
  - Portscan's window dependence has **no independent test** available without protected data. CIC-DDoS2019 has no
    scan, and CSE-CIC-IDS2018 stays closed until Phase 5.
  - What S3 can say is that the mechanism (a tool's fixed window as an identifier) recurs.
- **For the decision record (revisit after S3):**
  - Keeping the columns with the guardrail stands.
  - The added lesson: a model trained on one extractor's encoding must not be scored on another's without mapping
    −1 and 0 explicitly. The zero-cause categories of S1 are such a mapping. Adopted by the owner as rule 5 of
    `docs/decisions/tcp-window-columns.md`.

### Output hashes (sha256), `results/shortcut_s3b/`
```
7c63e939c679d776cd7109e671ccb897774be76fc155257390bc3939285edd1f  summary.json
b6632c6feb525d9d317cacd154dca31dfe9c8d2c125a17fcfcd3d8c7bacadeeb  label_inventory.csv
13c64dde1d7f02853aedac21f05f869a39e311d58bf3bf4f528eeb7474edc748  rows_by_label.csv
44a368599fda18219471f4a31f72f5a069e4467d651cad420221fecbceff58ec  zero_causes.csv
659c9b6561f10a070a3cc3dbf89b2b960e8da8ccf697a203f4d485fd35c845b3  rst_on_bwd.csv
3a9e82c62c796f8aec881fe3503b1011b9b5d1e36c344a0220f41389fc8210d8  key_values.csv
16cc4c433a035987faf38a09849b93177636ac626ae9e05dd822f0f8b218aeb3  top_values.csv
1f8485152901d1a100243fbec3ba91d954d9684d1a60b4accec7d778a370312e  near_pure_coverage.csv
```
