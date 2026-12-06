# Decision record: Config B closure and next steps

**Document A, engineering decision record.** It records what follows from Config B for the Aegis architecture and
the next work. The evidence is in Document B, `docs/config-b-results.md`.

- **Status: PENDING OWNER APPROVAL.** Sections 1 and 2 restate decisions already in force. The component decisions
  (section 3), the gates (sections 4 and 5) and the roadmap (section 6) are proposals. None is authorized until the
  owner approves it here.
- **Date:** 2026-12-06.
- **Governing principle (vision, 2026-11-09):** experiments decide the architecture. Aegis puts scientifically valid
  simulation and measurable defensive impact before increasingly complex learning algorithms.

## 1. What Config B showed, for engineering purposes
- The fixed CAGE-derived replay composition (37:63 over `brute_force` and `portscan`) gave no practically meaningful
  gain in held-out-family recall, against size-proportional replay or against no replay. The one distinguishable
  difference (`dos`, +0.07 percentage points near the maximum) is negligible.
- **The scope of that result is one fixed composition.** It is not a verdict on simulator-derived information in
  general, on adaptive weighting, or on adaptive co-training.
- `portscan` detection depends on the TCP window features in every arm, and `bot` in arm A on the missing-value
  markers. Whether those features are collection artifacts is not yet established.
- The run met every execution constraint: 34.29 of 71.5 CPU-h, exact determinism (240 of 240 rows), an identical
  neither-family control, and no invariant failure.

## 2. Already in force (no new decision)
- Config A (`25685b84dd83f65c`) and Config B (`7b900fea59b6cf35`) stay frozen. The Config B code, pre-registration
  and results are preserved as they are. No experiment is changed or rerun to look for a positive result.
- The Phase 1 shortcut verdicts are not revised. The fresh Config B audit is reported beside them.
- Phase 5, the external evaluation on CSE-CIC-IDS2018, stays untouched until every compared configuration is frozen.

## 3. Component decisions (proposed)

| Component | Proposed decision | Conditions |
|---|---|---|
| Config A, no replay | **Primary baseline** | The reference every later configuration is compared against |
| Config B code and results | **Preserve and archive** | Frozen under `7b900fea59b6cf35`. Negative and null findings stay in the record |
| CAGE-derived replay (B) | **Do not integrate** | Optional experimental variant only. Excluded from the default architecture. Kept as the fixed-replay comparator for Config C |
| Size-proportional replay (B0) | **Historical comparator** | Optional ablation comparator, not a system dependency |
| Replay subsystem | **Optional module** | Decoupled from core workflows. New development must not depend on it |
| Shortcut features | **Gate for robustness claims** | No detector is claimed robust until section 4 is complete. Ablation audits stay in every evaluation pipeline |
| PPO and adversarial training | **Gated** | Study and standalone sandbox prototypes may proceed. Aegis integration waits for the gates in section 5 |
| Opponent modeling | **Defer** | Until basic Red/Blue training is reliable (roadmap Phase 3) |

## 4. Shortcut features: a gate for claims, not for infrastructure (proposed)
Simulator and environment engineering may proceed. No detector is claimed robust until:

1. **Root-cause investigation:** trace where the TCP window features and the missing-value markers come from, and
   what they mean relative to the data collection. Train feature-ablation baselines, compare models with and without
   those features, and evaluate on independent data where a compatible schema exists, without touching the Phase 5
   external data.
2. **Permanent guardrails:** every future evaluation keeps feature-ablation tests, per-family results, cross-dataset
   checks where allowed, held-out scenario tests and a record of shortcut dependencies.

## 5. Gates before PPO and adversarial training enter Aegis (proposed)
Theoretical study and isolated sandbox work may continue. Integration into Aegis waits until all six pass:

1. The simulator produces reproducible episodes.
2. Rule-based Red policies run reliably.
3. A supervised Blue baseline works on simulator events.
4. Blue can take defensive actions that matter.
5. Rule-based Red against supervised Blue produces measurable episode outcomes.
6. Evaluation generalizes to unseen scenarios.

Each gate gets written acceptance criteria before work on it starts.

## 6. Roadmap (proposed)
### 6.1 The seven-phase plan stays
The seven-phase plan in `README.internal.md` ("Vision and roadmap", adopted 2026-11-09) is kept unchanged in scope:
1. baseline and integrity (closed 2026-11-09);
2. adaptive co-training (current: Config B is closing);
3. opponent modeling;
4. robustness and ablations;
5. external evaluation (pre-registered, untouched);
6. system integration, of validated components only;
7. interface and operations.

The steps below are the proposed order of work inside Phase 2, before Config C. They add gates. They do not replace
any phase.

### 6.2 Proposed order of work in Phase 2

| Step | Work | Gate it serves |
|---|---|---|
| 1 | **Close Config B:** documentation, audit evidence and status updates (this change) | - |
| 2 | **Shortcut investigation:** section 4, item 1 | Robustness claims |
| 3 | **Simulator investigation:** audit the 10.8% CAGE 4 mapping coverage (unmapped actions, redundant mappings, whether attack progression survives, what label conversion loses), and design a normalized Red-action-to-event interface | 1, 2 |
| 4 | **Interactive environment:** replace the sleeping defender with a loop in which Red acts, the state changes, Blue observes and responds, and the outcome is fed back | 1, 4 |
| 5 | **Supervised Blue baseline:** trained and evaluated on simulator events, with held-out scenario templates | 3, 6 |
| 6 | **Rule-based Red against supervised Blue:** verify that defensive actions measurably change episode outcomes | 5 |
| 7 | **Config C:** adaptive co-training under controlled conditions (section 7), only after steps 2 to 6 pass | - |

Generalization to unseen scenarios, attacker policies and behaviour changes is evaluated within Config C and in
Phase 4. Opponent modeling stays in Phase 3.

## 7. Config C stays planned (proposed)
B ≈ A does not remove the reason for Config C. It gives a clear baseline. The proposed comparisons:

| Comparison | What it answers |
|---|---|
| C against A | Does adaptive co-training improve over no replay? |
| C against B | Does adaptive co-training add anything beyond the fixed 37:63 replay composition? |
| B against A | What the fixed replay policy contributed. **Already tested** (Config B) |

- **Controlled conditions:** C keeps everything comparable that can be kept comparable: evaluation data and protocol,
  scenario difficulty, training budget and model architecture. Otherwise an improvement could come from an unrelated
  change rather than from adaptive co-training.
- **Research question proposed for Config C:** does adaptive interaction between attacker and defender produce
  measurable improvements in detection, defense and generalization against unseen attacker behaviour, beyond what
  fixed replay and a no-replay baseline provide?
- Config C needs its own pre-registration, owner signature and identity before any run, as Config B did.

## 8. Evaluation framework for the next phase (proposed)

| Outcome | Question | Metrics |
|---|---|---|
| Detection | Does Blue recognize suspicious activity? | Recall, precision, FPR, PR-AUC, time to detection, per-family results |
| Defense | Does Blue's response improve the episode outcome? | Attack success rate, simulated damage prevented, time to containment, defensive resource cost, unnecessary intervention rate |
| Adaptation | Does Blue hold up against changing Red behaviour? | Results on unseen policies, unseen scenario templates and modified attack sequences; recovery after a shift; degradation under distribution shift |

Feature ablation, independent data, deterministic execution and multi-seed reproducibility apply to all three. An
outcome metric is trusted only when they hold.

## 9. Config B closure checklist

| Item | Status |
|---|---|
| Audit evidence for every stage and the report step, in `docs/audits/` | Done (this change) |
| Document B, `docs/config-b-results.md` | Done (this change) |
| Document A, this record | Written. Sections 3 to 8 pending owner approval |
| Status in `docs/config-b-design.md` | Done (this change) |
| Status in `README.internal.md` (not tracked) | Done (this change) |
| Signed experiment unchanged (code, configuration, identity) | Verified before commit |

## Approval
- [ ] Owner approves sections 3 to 8 as written, or with the changes recorded here.

Approved by: ______________________ Date: ____________
