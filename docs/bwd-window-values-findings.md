# The backward window values 229 to 247: findings

**Status: APPROVED by the owner on 2026-12-21, after the verification in section 7.** The reinterpretation of S1
and S2 (section 5) is accepted. Their numbers are unchanged, and both approved notes carry a dated cross-reference. Open item 2 of `docs/shortcut-investigation-closing.md` (owner,
2026-12-20): determine the origin of the backward window values 229 to 247, and whether they reflect traffic
behaviour, extraction, or host characteristics.

- **Script:** `analysis/bwd_window_values/descriptive.py` (sha256 `ac6c3d218655e363b43c848dd85458acffb9a1e3e49bf3c63a544b6cff7221c7`). No model was fitted.
- **Output:** `results/bwd_window_values/` (git-ignored).
- **Data:**
  - improved CICIDS2017: primary rows, TCP flows with backward packets;
  - the original release;
  - CIC-DDoS2019.
- **Source code:** read from the improved release's extractor (Engelen's CICFlowMeter fork), by a fetch of its
  public repository. URLs are in section 4.

## 1. Answer
**Host characteristics plus extraction. Traffic behaviour enters only through how a flow ends.**
- **Host:** 229 to 247 is the TCP window field that a Linux host using window scale 7 advertises after the
  handshake. Linux's initial receive window is 29200 bytes, and 29200 / 2^7 = 228.1, which a host advertises as
  **229**. Slightly larger values (235, 237, 243, 245, 247) are the same window grown a little by
  receive-window autotuning.
- **Extraction:** in the improved release, "Bwd Init Win Bytes" is **the window of the flow's last backward
  packet**, not of the SYN-ACK.
  - The extractor that produced the release overwrote the value on every backward packet.
  - A later fix changed that, but after the release was made (section 4).
- **Traffic:** whether the last backward packet is an ordinary ACK (229 to 247 on a Linux host), a reset
  (window 0), or the SYN-ACK itself (when it is the only backward packet).

## 2. Evidence from the data (improved release)
TCP flows with backward packets: 1,049,904 rows. Backward value 229 to 247: 293,356 rows.

1. **These flows hold the handshake:** 99.2% have two or more SYNs. My first hypothesis, that such flows start
   mid-connection, is rejected.
2. **The value depends on how many backward packets the flow has** (handshake flows):

| backward packets | recorded backward value |
|---|---|
| 1 | the unscaled SYN-ACK window in 94.5% (29200: 605, 28960: 520), else 0 |
| 2 | mostly 0 (a reset) or 28960 |
| 3 or more | 229 to 247 in 38% overall; 235 and 229 dominate on the testbed web server |

3. **On the testbed web server (192.168.10.50), the value grows with flow length:**

| backward packets | share 229–247 | median |
|---|---|---|
| 3 | 42.6% | 0 |
| 4–5 | 99.8% | 229 |
| 6–10 | 98.6% | 235 |
| 11–50 | 59.6% | 243 |
| 51–1,000 | 1.1% | 1,174 |

   A first packet's window would not grow with the flow's length; the last packet's does, as the receiver's
   window opens. With three packets the last is often a reset (window 0).
4. **Who sends it:**
   - 93% of these rows come from 192.168.10.50, the testbed's Ubuntu web server, on ports 80, 22, 21 and 139.
   - In all, 1,312 hosts send these values, many of them internet web servers (for example 50.63.243.230 and
     72.167.239.239). So it is a property of Linux hosts in general, not of one machine.
   - The same server's flows that have only the SYN-ACK backward record 29200 or 28960. That is the same host's
     unscaled window, seen when the SYN-ACK is also the last backward packet.
5. **A median flow is short:** flows with backward 229 to 247 last 0.58 s at the median. Flows with a large
   backward value last 10.4 s.

## 3. The other two datasets
- **Original CICIDS2017:** 229 to 247 also lead dos's backward values (S3a). The SYN test cannot be made there:
  its SYN counter is 0 on 98% of rows in every class, as its RST counter is (S3a). It has no IPs. Whether its
  extractor also kept the last packet is not established.
- **CIC-DDoS2019:**
  - Its SYN counter is unusable too: 0 even on SYN-flood flows.
  - The values come mainly from 192.168.50.1, that testbed's web server (7,786 rows), and other testbed hosts.
  - Which packet its extractor (CICFlowMeter-V3) kept is not established.

## 4. Evidence from the extractor's source
- **The fork today:** Engelen's fork of CICFlowMeter, master, `BasicFlow.java`.
  - The backward value is set in `addPacket` only while it is still 0.
  - So today it keeps the first non-zero backward window. The code's own comment calls this "first non-zero
    value".
- **The change:** commit `2ad81fd`, 2023-07-18, "Init_Win_bytes_backward correction" (merged through pull
  request #14, "Init bwd win byte bug", 2023-07-20), replaced an unconditional
  `Init_Win_bytes_backward = packet.getTCPWindow();`.
  - **Before it**, the value was overwritten on every backward packet, as in upstream CICFlowMeter, and ended
    as the last backward packet's window.
- **Timing:** the improved release (CNS 2022) predates the change, which matches every observation in section 2.
- **The forward value** is set once, from the flow's first packet (the SYN), in both versions. That is why
  forward values such as 29200 and 8192 are the operating systems' unscaled SYN windows (S1).
- **Sources** (read 2026-12-21; the commit history was read from the first page only):
  - https://raw.githubusercontent.com/GintsEngelen/CICFlowMeter/master/src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java
  - https://github.com/GintsEngelen/CICFlowMeter/commit/2ad81fd91ecaaf0d03653a9668e4bf29ee13e349
  - https://github.com/GintsEngelen/CICFlowMeter/commits/master/src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java
  - https://raw.githubusercontent.com/ahlashkari/CICFlowMeter/master/src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java
    (upstream, for comparison)
- **Not found:** the repository's README does not say which commit produced the released CSVs.

## 5. What this changes in earlier findings
- **S1, backward real zero:** the claim "a backward real zero is an RST reply" stands, with a sharper meaning.
  **The flow's last backward packet was a reset** (a reset's window field is 0). That is why 100% of portscan's,
  brute_force's and dos's backward real zeros carry a backward RST.
  - Portscan's S2 dependence on "the zero's cause" is therefore a dependence on the flow ending with the
    target's reset. That is still behaviour: a closed port's answer.
- **S1 and S3a, dos's backward 235 and 229:** these are not a testbed signature in themselves. They are the
  Ubuntu victim server's ACK window at the end of short HTTP flows, so they reflect the host's operating system
  and the attack's short connections.
- **"Bwd Init Win Bytes" is misnamed in the improved release.** It is the last backward window, and its
  distribution depends on flow length.
- **Comparisons across extractors (rule 5 of the decision record) are harder than recorded:**
  - The fork after July 2023 writes a different feature under the same name.
  - Upstream and V3 may differ again.
- **Decision record, rule 5:** the zero-cause mapping does not cover this. Two extractors can agree on the
  encoding of 0 and -1 and still define the backward value differently.
- **Proposed for the owner:** add to rule 5 that the backward window is comparable only between extractors
  known to keep the same packet.

## 6. Limits and hashes
- **Inference, not packets:** the "last packet" reading comes from aggregates and from the source history. No
  pcap was examined, and no flow was traced packet by packet.
- **Commit history:** only its first page was read. An earlier change to these lines, before 2021, cannot be
  ruled out, but the data do not suggest one.
- **Host claims:** the Linux window scale 7 and the initial window of 29200 are general knowledge of Linux
  defaults. The operating systems of the 1,312 hosts were not established.
- **Run:** local machine, 26.7 min, 3.3 GB peak.
- **Output hashes** (sha256, `results/bwd_window_values/`):

```
046609ad2feabf01b45ddd8e8788032ea78a67bc4ab5289b9002e388ff6b3a2b  ddos2019_229_247_senders.csv
adf36f43a6cb33b0fa3e687a67d9acf23eed124d9784f9f7707d15e18fcd1b4a  ddos2019_syn_by_class.csv
98c4b285f81811b189f8b095ff75209b8a66405bfd9a85cce61968e5df5ece45  improved_229_247_senders.csv
095f05794351d784a8e09b3e5a909dd3e4175ae163cf13c8726ddb20c59d90df  improved_229_247_values.csv
0e95449eb9fdf9c832b8dd9c4b301068ad5d203ab5da5f59815a9018f0049c3e  improved_continuation.csv
5cae15a13a36e576bb69d2067a0012c8ae5f9fb94e52bd2857b758b5cd5bfc46  improved_fwd_class_by_bwd_class.csv
9f8d660caa6cf8958762dec5a2a145b05beeef77997f071d89c484bd00882878  improved_handshake_by_bwd_packets.csv
0510e3b2de6b61b69d502b813f98a8dff6fee0af286a07c4e23dc5c76557fabd  improved_handshake_one_bwd_packet_values.csv
221599185874ca23beb1184357e7252b61b27e4644eb7075c7e33ecf25e6c0c0  improved_host50_by_bwd_packets.csv
4c27a043c948cf0c611a2d9ab6c5cd43aad13deb64ebfc3318b15d6ed8718b23  improved_host50_value_by_flow_length.csv
a46fc77c14b8599ca8ec5f1af17cd1b4afadc0e90f12503434a789d3114b0e6b  improved_hosts_handshake_vs_midflow.csv
8631210cf0542d9fc6bb7b35621b71d15640c5706019d4912e81f580a19d4efb  improved_syn_by_class.csv
4659bb6bf6019bc139a6eaf5e0b0e3b035dfb84597ec5fd2d21db1c8fbf1714d  improved_syn_by_class_family.csv
c61484c2e2d51c48d95312dea40cada9c606f7aaa3de584d7accb67b5e8bf825  original_syn_by_class.csv
fe4c9b7c9a88ff753dc25a956acfa94008d6a535d3d098b49096f3f664df11ce  summary.json
```

## 7. Verification at review (2026-12-21)
The owner asked for the two weak points to be checked before accepting: the packet-level inference and the
incomplete source history.

### 7.1 A test that separates the two rules
- Script: `analysis/bwd_window_values/verify_last_packet.py` (sha256 `a97acf16e073098637e58bf66b6107363fcd0fb0fe656dd969b57851bbd289e4`).
- Output: `results/bwd_window_values_verify/verify_last_packet.json` (sha256 `fafb0c784922bc7d6236ddc96e9eea5944350bb97d1b1015227d7481080bc4cf`).
- The test, on 754,252 improved-release TCP handshake flows with three or more backward packets:
  - Under "last backward packet", a backward reset (window 0) at the end records 0.
  - Under "first non-zero" (the fork after `2ad81fd`), the SYN-ACK's window is kept whatever follows.

| measure | result |
|---|---|
| a recorded 0 comes with a backward RST | **99.99%** |
| a 0 without any backward RST | **0.0004%** (4 per million) |
| a 0 when a backward RST is present | 59.8% (the reset is not always the last backward packet) |
| SYN-ACK-like values (29200, 28960, 65535, 8192, …) | **0.5%** (the "first non-zero" rule predicts nearly all) |

- **"First non-zero" is ruled out for the released data.** A 0 after a non-zero SYN-ACK is impossible under that
  rule, yet it occurs in 59.8% of flows with a backward reset, and only with one.
- **The last-packet rule fits every measure.** The data alone cannot exclude a rule that keeps some other late
  packet, but the source closes that gap.

### 7.2 The source at the time of the data
- **Full history:** all 28 commits touching `BasicFlow.java` were listed (one page, no further pages).
- **The last commit before 2022-07-01:** `9114097`, 2022-06-27, "ICMP implementation", the companion page's
  "Added ICMP protocol support".
  - Read in full at that commit (raw file, complete).
  - In `addPacket`'s backward branch the assignment `Init_Win_bytes_backward = packet.getTCPWindow();` is
    **unconditional**.
  - `Init_Win_bytes_forward` is set only in `firstPacket`.
- **Between `9114097` and the fix `2ad81fd` (2023-07-18)** the history lists only `e19a160` (2022-10-14) and
  `381bc30` (2023-07-17). Neither diff touches these lines.
- **The tool page** (https://intrusion-detection.distrinet-research.be/CNS2022/Tools_Documentation.html) names
  this fork as the fixed tool. Its listed changes map to commits up to `9114097`.
- **Still inferred:**
  - No page names the commit that produced the released CSVs.
  - The paper's month is not established (the companion page gives 2022).
  - The history list was partly read from a summary of a long API response. The commit pages themselves were
    read verbatim.

### 7.3 Conclusion
**Supported.** Two independent lines agree:
- the data's behaviour, including a test the two candidate rules disagree on;
- the code in force from mid-2022 until July 2023.

No packet capture was examined. That limit stands, but it no longer carries the conclusion alone.
