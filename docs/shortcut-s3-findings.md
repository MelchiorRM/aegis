# Shortcut investigation S3: findings on independent and cross-extractor data

**Status: DRAFT, for the owner's review. S3a is complete; S3b (CIC-DDoS2019) is in progress.** Stage S3 of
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

## S3b. CIC-DDoS2019 descriptive pass (in progress)
- **Archives** (downloaded by the owner from UNB; integrity tested with `unzip -t`, no errors):
  - `CSV-01-12.zip`: 2,330,434,641 bytes, sha256 `d5224f73b59f2be783b620bc7046f4bf467c1fe226cfdbc036359ab40f32930d`.
    11 CSVs, 22.3 GB unzipped: DrDoS_DNS, DrDoS_LDAP, DrDoS_MSSQL, DrDoS_NetBIOS, DrDoS_NTP, DrDoS_SNMP,
    DrDoS_SSDP, DrDoS_UDP, Syn, TFTP, UDPLag.
  - `CSV-03-11.zip`: 918,815,761 bytes, sha256 `a81d8ce59a819d13e6bfea4e4812d6d144d0572b6d2c42d8e0c0a8cf1c26c263`.
    7 CSVs, 8.7 GB unzipped: LDAP, MSSQL, NetBIOS, Portmap, Syn, UDP, UDPLag. It also holds a LibreOffice lock
    file, `.~lock.UDPLag.csv#`.
- **No PortScan file.** The testing day (03-11) has Portmap, which is a different attack. Whether any scan
  flows are labelled inside other files is checked before S3b says anything about portscan.
- Extracted to `data/cic_ddos2019/` (git-ignored). Next, before anything is computed:
  - per-file hashes;
  - the column check (`Init_Win_bytes_forward`/`_backward`, the packet counts, `Protocol`, the RST columns);
  - the label inventory;
  - the known re-save fault (index column, rewritten timestamps).
