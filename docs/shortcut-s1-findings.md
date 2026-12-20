# Shortcut investigation S1: findings on the TCP window columns (improved CICIDS2017)

**Status: APPROVED by the owner on 2026-12-19.** Stage S1 of `docs/shortcut-investigation-plan.md`. No model
was fitted. Only development data was read, and it had already been used in full by Phase 1 and Config B.

- Script: `analysis/shortcut_investigation/s1_window_descriptive.py`
  (sha256 `c64b0fe2ebe6b19c82edaf5e380f3551b57b5d57bb5cd91c1d414ff1cfeebf3e`)
- Output: `results/shortcut_s1/` (git-ignored); hashes in section 6. Run time 3 min, 2.2 GB peak.
- Rows: the 2,087,997 primary rows exactly as Config A loads them; 1,705,736 remain after Config A's duplicate
  removal ("cleaned"). The host and day columns were re-read from the same files and matched against the loaded
  data on 7 columns before anything was computed (`summary.json`, `alignment`).
- Counts below are cleaned rows unless marked raw.

> **Cross-reference, 2026-12-21** (`docs/bwd-window-values-findings.md`, approved): in the improved release,
> `Bwd Init Win Bytes` holds the window of the flow's **last** backward packet, not the first. So:
> - "backward real zero, every one an RST reply" (section 1) reads: the flow's last backward packet was a reset;
> - the backward values 229 to 247 (sections 2 and 4) are a Linux host's scaled ACK window at the end of the flow:
>   for dos, the Ubuntu victim server's, not a testbed signature in themselves.
>
> No number in this note changes.

## 1. What the columns record (Q1, acceptance criterion 1)
- No negative values. Every non-TCP row has 0 in both columns, and no non-TCP row has a nonzero window. So a 0 has
  three causes, not two: **not_tcp**, **unobserved** (TCP, no packet in that direction) and **real_zero** (TCP,
  packets in that direction, initial window 0).

| family | rows | fwd: not_tcp / unobserved / real_zero | bwd: not_tcp / unobserved / real_zero |
|---|---:|---|---|
| benign | 1,423,443 | 843,965 / 28 / 4,478 | 843,965 / 5,692 / 30,406 |
| portscan | 7,695 | 181 / 0 / 0 | 181 / 204 / 5,296 |
| brute_force | 6,933 | 0 / 0 / 0 | 0 / 0 / 3,952 |
| dos | 266,778 | 0 / 0 / 2,598 | 0 / 0 / 2,316 |
| heartbleed | 11 | 0 / 0 / 10 | 0 / 0 / 0 |
| infiltration | 36 | 0 / 0 / 9 | 0 / 1 / 2 |
| bot | 736 | 0 / 0 / 0 | 0 / 0 / 0 |
| web_attack | 104 | 0 / 0 / 0 | 0 / 0 / 0 |

(`zero_counts_by_family.csv`; shares in raw and cleaned rows in `zeros_by_family.csv`.)

- **Most zeros in both columns are "not TCP"** (benign UDP and other traffic). "Unobserved" is rare: 28 forward
  rows and 5,897 backward rows in total.
- **A backward real zero is an RST reply, in every family** (`summary.json`, `bwd_real_zero_rst`): every flow in
  portscan (5,296; raw 197,442), brute_force (3,952), dos (2,316) and infiltration (2), and 30,379 of 30,406
  benign flows, carries `Bwd RST Flags` > 0. Portscan's typical flow is one forward SYN and one backward RST/ACK,
  the reply from a closed port, which carries window 0 by protocol. So in this extractor a backward real zero
  means "the reply was a reset". That comes from the protocol and from how the attack works, not from the testbed.
- **Bot has no zero in either column.** Config B's bot result under `neutralize_missing_markers` (drop 0.339,
  arm A) cannot come from bot rows changing, because that transform leaves every bot row as it is. It has to act
  through the other rows: what the model learns from the rows whose zeros are replaced (portscan above all), or
  where the 1% FPR threshold falls on benign scores. This fits Phase 1's finding that bot detection depends on
  portscan rows being in training. S2 can test it; S1 cannot.

## 2. Where the values come from (Q2, acceptance criterion 2, the S1 part)
Labels: **behaviour** (how the attack works), **tool** (fingerprint of the attack tool), **testbed** (operating
system or configuration of the testbed hosts), **undecided**. Reading 29200 and 8192 as Linux and Windows default
windows, and the small portscan values as nmap probes, rests on general knowledge of those stacks and tools. The
dataset documents neither.

| family | value(s) | evidence | label |
|---|---|---|---|
| dos | (29200, 235) Wednesday; (8192, 229) Friday | the two pairs follow the two days exactly: all 95,144 Friday rows have bwd 229. The forward value matches the attacking machine's OS default (Linux tools on Wednesday, Windows DDoS on Friday). Backward is the victim server 192.168.10.50, whose benign replies sit in the same range (245, 243, 227, 229). Near-pure pairs cover 98.8% of dos | **testbed** |
| portscan | fwd 1024 (5,170 rows vs 25 benign) | nmap's default SYN-probe window | **tool** |
| portscan | fwd 1, 3, 4, 16, 63, 128, 512, 31337, 32768 (20 to 78 rows each, 0 benign) | match nmap's OS-detection probe windows | **tool** |
| portscan | bwd 0 (5,296 real zeros) | RST/ACK from closed ports (section 1) | **behaviour** |
| portscan | bwd 28960, 29200 | SYN-ACKs from open ports on Linux victims | **testbed** (victim OS) |
| bot | fwd 8192 (all 736 rows) | the infected hosts are Windows machines whose benign traffic also has 8192 (258,441 benign rows) | **testbed**, not distinctive |
| bot | bwd 237 (666 rows) | sent by the C2 server 205.174.165.73, which no benign row contacts. 237 also occurs in 5,825 benign rows, and the pair (8192, 237) has 4,182 benign rows, so it is not near-pure (bot coverage 0.1%) | **testbed** (C2 host), weak |
| brute_force | fwd 29200; bwd 247; bwd 0 | attacker OS default; victim's normal reply; bwd 0 = RST (section 1) | **testbed**; bwd 0 **behaviour** (refused or reset logins) |
| web_attack | fwd 29200; bwd 1149 to 1176 | the pair (29200, 1174) covers 35% of rows; cause of the backward value unknown | **undecided** |
| infiltration, heartbleed | various | 36 and 11 rows, too few | **undecided** |

- **Victim and attacker windows are fixed by the hosts.** All non-benign traffic, except bot and infiltration, comes
  from one address (172.16.0.1, the attacker network's gateway), and most of it goes to one victim (192.168.10.50)
  (`hosts_by_family.csv`). So a window value per family largely names a host pair.
- **Open question about the extractor.** Backward values such as 229 to 247 are far below a normal SYN-ACK window.
  Either the first backward packet recorded is not the SYN-ACK, or the value is stored after window scaling. S1
  does not settle this. It affects the meaning of "initial window", not the zero classification.

## 3. Values that identify a family on their own
"Near-pure" means a (fwd, bwd) pair whose cleaned rows are at least 95% one non-benign family (`near_pure_pairs.csv`,
`near_pure_coverage.csv`): dos 98.8% of rows, infiltration 83%, portscan 73%, web_attack 35%, bot 0.1%,
brute_force 0%, heartbleed 0%.
- Caveat: this is computed over all families together. In held-out-family evaluation the held-out family is not in
  training, so a near-pure pair shows that the value **can** identify the family, not that a model trained
  without that family relies on it. Config B's ablation gives the dependence; S2 measures it per variant.

## 4. Inputs for S2 (fixed at S2's pre-registration, not here)
- **Variant 3 (re-encode):** S1 supports three separate indicators per direction (not_tcp, unobserved, real_zero)
  in place of a single 0 (real_zero is in effect "backward RST"), with the window kept for the other rows.
- **Variant 4 (testbed values):** candidates are the forward values fixed by the attacker OS (29200, 8192) and the
  backward values fixed by the victim server. The nmap values are a tool fingerprint: removing them tests
  "detects nmap", not "detects scanning". How to bin or remove them is a choice to make at S2's registration.
- **The bot mechanism (section 1):** S2 can add an arm that neutralizes zeros in training rows only, or in test
  rows only, to locate the effect. This is a proposal, not yet in the plan.

## 5. Acceptance criteria status
1. Meaning settled: **met.** Every 0 is classified, with a third class (not_tcp) added, and every backward real
   zero is traced to an RST reply. The 27 benign exceptions and 7,095 forward real zeros were not traced further.
2. Origin assessed: **in progress.** Section 2 covers the values found here. Which values the models rely on comes
   from S2.
3 to 6: not started (S2, owner decision, guardrail, limits).

## 6. Output hashes (sha256)
```
18cd9e6193c9f94b69ab2dca3b973c402e69a46aafbc2a85236f663050097cb6  hosts_by_family.csv
c2c305640cf97794b482e09bff7a4d44597b73498e5caa8bbb381db39b25ddde  key_values_by_family.csv
3bfe491bb6792f36157c98ca60c0f519642ca46a875d16592d8109dfec91d865  near_pure_coverage.csv
cd893b28805cd09b151c8fc8b0af12e3ff19b36f7c233a4552cff3c1385d944e  near_pure_pairs.csv
2487f39b6e981e86e7fe5e80c3a552c1b77990f6c857c64f977d2deecd0b4b21  rows_by_family_day.csv
6540d3421535dd45b9d494e89acbfa750ccd89852ee21b4296cc75bbac343634  top_values.csv
0b27baaf1e69f91d89111a1d9fed25a6a8482312dc44dcbe7556f9a7e60afb44  zero_counts_by_family.csv
53ede701fb23a77958f73dba546792f51b07a399c0f039bac030c762d9a423a1  zeros_by_family.csv
fffa421bde2bc2865d884e42c87d86ee213931c55a31ee8bf828c9c8a777b248  summary.json
```
Rerunning the script reproduces every number in this note.
