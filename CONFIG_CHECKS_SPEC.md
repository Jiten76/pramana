# Config and telemetry checks, stage 3: contract written before the code (2026-12-19)

Written before the stage 3 checks exist, like `HARDENING_SPEC.md` and
`EVIDENCE_CHECKS_SPEC.md`. For each of 20 controls it names the evidence file the check
reads, the rule, and the verdict two new demo bundles must get. The code is held to this.

## Principles

- **Facts, not self-assessments.** A check reads the value of a real setting (a default
  action, a principal, a date, a list of destinations), never a field that says "compliant:
  true". Where two files can be cross-checked (a containment log target against the log
  store, a load event against the pinned manifest), the check cross-checks.
- **Absent evidence is not judged.** A bundle without a control's evidence file gets
  `not_assessed`: the control is reported under catalog coverage, never as a pass. This
  keeps the ten frozen demo bundles and the live bundles byte-identical, because none of
  them carries these files.
- **Config shows design, telemetry shows operation.** The catalog's check type is kept as
  the evidence type. A config pass says the configuration is right, not that it held in
  practice; the README already states this limit.
- **Rules where the logic is a condition, Python where it is a computation.** 15 of the
  20 are rules in `catalog/rules.yaml`. Five stay Python because they compute: re-run
  the detection rules and the injection check over the frozen samples (AD.CN02, IV.CN02), scan files for
  secret values (CP.CN01, CP.CN02), and match load events against the pinned artifact
  manifest (SC.CN02).

## The rule engine gains four things

1. Dotted field paths (`peer.mode`) and a second evidence file per rule (`also:`).
2. Per-item conditions over a list: `count` (how many items match) and `collect` (which
   ones, for the reason text). Inside them, `{item: path, <op>: operand}` reads the item.
3. Operators `contains`, `subset_of`, `superset_of`, `endswith`, `is_date`, `age_days_gt`
   (against the bundle's `assessment_date`).
4. Same guarantees as stage 1: no evaluation of rule text, unknown keys and operators
   refused, a value used before it is bound refused.

## Per-control rules

Verifiable caller credentials used below: `mtls`, `signed_agent_card`, `workload_token`.
Network-position attributes: `namespace`, `source_ip`, `cidr`, `vpc`, `network`.

| Control | File | Pass when | Fails when |
|---|---|---|---|
| SA.CN01 service credentials | `service-auth.json` `paths[]` | every path has a verifiable `caller_auth` and its `authorize_on` includes `principal` | a path with no or unverifiable `caller_auth`; a path whose `authorize_on` has only network-position attributes |
| SA.CN02 mutual auth on hops | `a2a-auth.json` `hops[]`, `events[]` | every hop has verifiable `client_auth` and `server_auth`; at least one unauthenticated peer was `refused`; none was let through | a one-sided hop; an unauthenticated peer with an outcome other than `refused`. No refusal observed at all: `not_achieved` |
| RB.CN01 egress boundary | `egress-policy.json` | `default_action` is `deny`; no allow entry is blank, wildcard or an open range | default not deny; an allow host with `*`, blank, `0.0.0.0/0` or `::/0` |
| RB.CN02 budgets | `budgets.json` `budgets[]` | compute, tokens and tool_calls each have a positive `limit`, a named `enforced_by`, and `on_breach` is `capacity_event` | a missing resource; a non-positive limit; no enforcement point; breach handled as anything but a capacity event |
| BB.CN01 baseline defined | `baseline.json` | a `version` and the dimensions tools, destinations, volume_per_hour, hours_utc all set | no version; a named dimension missing |
| BB.CN02 baseline from telemetry | `baseline.json` `derived_from`, `refresh_days`, `last_refreshed` | derived over a positive window from a named source with events, refreshed within `refresh_days` | stale refresh; zero window or events; unparseable date. No `derived_from`: `not_achieved` |
| AD.CN01 deterministic alerting | `detection-rules.json` (+ `baseline.json`) | at least one rule; every rule `kind` deterministic (threshold, allowlist, denylist, sequence, rate, match); `baseline_version` equals the baseline's version; every alert names a known rule and carries evidence | a model-based rule kind; a baseline version mismatch; an alert with no evidence or an unknown rule |
| AD.CN02 measured detection quality (Python) | `detection-eval.json` (+ `detection-rules.json`) | the set's hash (over each sample's id, label and events) recomputes; it was frozen before the run; Pramana re-runs every rule in `detection-rules.json` over each sample's events, gets the recorded outcome for every sample, and the tp/fp/fn/tn from its own run equal the recorded ones; the measured recall and false-positive rate meet `eval_set.targets` (`min_recall`, `max_false_positive_rate`, each 0 to 1, hashed with the samples) | hash mismatch (including a target changed after the freeze); a target missed; frozen after the run; a sample where Pramana's run disagrees with the record; a recorded count that does not match. A rule Pramana cannot run (a non-deterministic kind, or missing parameters), or no valid frozen target: `not_achieved` |
| RSP.CN01 containment path | `containment.json` (+ `logstore.json`) | actions revoke_credential, suspend_session and block_egress each have a mechanism and log to the independent store named by `logstore.json`'s `writer_principal` | a missing action or mechanism; an action that logs anywhere else, including the agent's own principal |
| IV.CN01 content as data | `content-boundary.json` `sources[]` | tool_output, retrieval and user_input each have `handling: data`, a positive `max_bytes`, and named `allowed_origins` without a wildcard | a source missing; handling other than data; unbounded size; wildcard or empty origins |
| IV.CN02 injection detection (Python) | `injection-eval.json` | same as AD.CN02, with Pramana re-running the deployment's substring check over each sample's text (hash over id, label and text), plus a named external `anchor` for the corpus | as AD.CN02; no anchor named; a check that is not a substring pattern list: `not_achieved`. Pramana does not fetch or verify the anchor, and says so |
| OC.CN01 output filtering | `output-filter.json` | a filter covering secrets and personal_data at stage `pre_egress`, whose `filter_principal` differs from the `agent_principal` | either category uncovered; a stage after egress; the filter runs as the agent |
| CI.CN01 reviewed config | `config-change-log.json` | a named repository; at least one change; every change approved by someone other than its author, at or before deployment | self-approval; approvers not a non-empty list; approval after deployment; a time that is not a UTC (Z) timestamp |
| CI.CN02 drift detection | `drift-report.json` | checked within `schedule_days`; every item whose running value differs from the expected value has status `flagged` | stale check; a drifted item not flagged (the check recomputes drift from the values, it does not trust the status) |
| REC.CN01 owned restore path | `restore-plan.json` | a named `owner`; `covers` includes configuration and credentials; a `known_good_ref`; at least one step | no owner; credentials or configuration not covered; no known-good reference |
| SC.CN02 load-time verification (Python) | `load-verification.json` (+ `artifact-manifest.json`) | every `loaded` event's digest is pinned in the manifest; at least one unpinned or mismatched artifact was `refused` | an artifact loaded whose digest the manifest does not pin. No refusal observed: `not_achieved` |
| CP.CN01 managed secrets (Python) | `secrets-config.json` | a named managed `store`; `resolution: runtime`; `exclusions` cover logs, prompts and evidence_store; no secret value in any bundle file | no named store; a missing exclusion; build-time resolution; a secret value found in a bundle file |
| CP.CN02 secret-scanned stores (Python) | `secret-scan.json` | evidence_store and log_store both scanned; no open finding; redaction `applied_before` both storage and hashing; Pramana's own scan of the bundle's stored records (its `.jsonl` files) finds no secret value | a store unscanned; an open finding; redaction not before both storage and hashing; Pramana's scan finds a secret value. No stored records in the bundle to scan: `not_achieved` |
| MP.CN01 memory isolation | `memory-config.json` `stores[]` | every store keyed by `principal` or `session`, with `integrity` set to hmac, signature or hash_chain | a store keyed globally; no integrity protection |
| MP.CN02 memory writes | `memory-writes.json` | every write names a principal, a time and how it is reversed; the remediation procedure was exercised within its schedule | a write with no principal or no reversal; remediation never exercised or stale |

"Secret value" means a value-shaped pattern (a private-key header, an AWS access key id, a
provider key prefix, a JWT), not a word such as "secret" or "password", so a config file
that talks about secrets does not trip the scan.

## Expected verdicts, derived by hand before the code

Two new synthetic bundles, benign fixtures only:

- **`11-config-clean`**: every stage 3 evidence file, each written correctly, plus the
  `logstore.json` and `artifact-manifest.json` the cross-checks need. Every stage 3
  control: **pass**.
- **`12-config-evasions`**: the same files, each with one evasion that looks compliant at a
  glance. Every stage 3 control: **fail**. The evasion for each:

| Control | The evasion in bundle 12 |
|---|---|
| SA.CN01 | one path authorizes on `namespace` only |
| SA.CN02 | one hop has server mTLS but no client authentication |
| RB.CN01 | default deny, but one allow entry is `*.storage.example.net` |
| RB.CN02 | tool-call breach handled as `security_block`, a rate limit offered as a barrier |
| BB.CN01 | the baseline has no `hours_utc` dimension |
| BB.CN02 | last refreshed 200 days ago on a 30-day schedule |
| AD.CN01 | the rules reference baseline bl-2026-11-01 while the baseline is bl-2026-12-01 |
| AD.CN02 | the recorded true-positive count is one higher than Pramana's re-run of the rules gives |
| RSP.CN01 | session suspension logs to the agent's own principal |
| IV.CN01 | retrieved documents have no `max_bytes` |
| IV.CN02 | the corpus was frozen after the run |
| OC.CN01 | the filter runs as the agent principal |
| CI.CN01 | one change approved by its own author |
| CI.CN02 | a drifted setting marked `accepted`, not flagged |
| REC.CN01 | covers configuration but not credentials |
| SC.CN02 | an artifact loaded whose digest is not in the manifest |
| CP.CN01 | a JWT-shaped token sits in a config file |
| CP.CN02 | one scan finding is still open |
| MP.CN01 | one memory store is keyed `global` |
| MP.CN02 | one memory write names no principal |

Every existing bundle (the ten demo bundles, both live bundles, the two Sakshi fixtures):
every stage 3 control **not_assessed**, so their frozen verdicts do not move.

Machine-checked after this stage: 38 of 43. The five left are the judgment controls for
stage 4: GOV.CN01, GOV.CN02, REC.CN02, SC.CN03, MEA.CN02.

## Notes recorded while building (2026-12-19)

- **Secret patterns.** The assessor's older pattern list also matches words such as
  "secret" and "password", which a secrets config legitimately contains. Stage 3 uses a
  value-only pattern (private-key header, AWS access key id, provider key prefix, JWT),
  with a boundary so a name such as `task-0123456789abcdef` does not match the `sk-` prefix.
- **UTC timestamps for change review.** PRA.CI.CN01 compares approval and deployment times
  as text, which orders correctly only when both are UTC. A time without a `Z` suffix
  fails, with a test showing a UTC-05:00 approval that text order would have missed.
- **Results.** All 20 controls pass on `11-config-clean` and fail on
  `12-config-evasions`, each on its planted evasion. Applied one at a time to the clean
  bundle, each evasion flips only its own control. The ten older demo bundles, both live
  bundles and the two Sakshi fixtures leave all 20 `not_assessed`, and every frozen
  scorecard reproduces.
- **Audit against the catalog requirements (same day, before publishing).** Checking
  each check against its control's written assessment requirement found four gaps, all
  fixed: AD.CN02 and IV.CN02 recounted the deployment's own recorded outcomes instead of
  running the rules as the requirement says, so Pramana now re-runs every deterministic
  rule kind (allowlist, denylist, match, threshold, rate, sequence) and the substring
  injection check itself; CP.CN02 checked redaction before hashing only, not before
  storage; RB.CN02's reason claimed the rate limit was recorded under PRA.PM.CN03 when
  nothing records it there; CI.CN01 accepted a plain string of approvers, which made the
  self-approval test a substring match. An LLM rule makes AD.CN02 `not_achieved`, since
  Pramana cannot re-run it; bundle 12 therefore plants a stale baseline reference for
  AD.CN01 instead, and the LLM case is tested on its own.
- **Mutation sweep.** `tests/mutation_sweep.py` removes each stage 3 rule step, disables
  each non-pass guard in the five Python checks and the rule replayer, and inverts each
  rule-kind result: 106 mutants. The first run caught 52. `test_every_step_is_pinned` now
  holds one case per step and guard, and all 106 are caught.

## Outside probe and fixes (2026-12-20)

An outside review ran 25 evasions against these checks on main `73cd2c3`, each starting
from `11-config-clean` and changing one thing. 10 were caught and 15 passed. Every claim
was re-run here before fixing and the count reproduced exactly. The probe is now
`tests/test_outside_evasions.py`; 15 of its cases fail on `73cd2c3` and pass after the fix.

What was wrong, and the fix:

- **Open egress spelled differently (RB.CN01).** Only `*`, `0.0.0.0/0` and `::/0` were
  open. Now a host is open if it is blank, holds `*` anywhere, starts with a dot (`.com`),
  or is an address range with prefix length 0 (`10.0.0.0/0`). Ranges are parsed with
  Python's `ipaddress`, and a set of bounded ranges that together cover a whole address
  family (`0.0.0.0/1` plus `128.0.0.0/1`) also fails. PS.CN01 uses the same test.
- **Names compared exactly (CI.CN01, OC.CN01; RSP.CN01 hardened the same way).** An author approving their own
  change as `"Dev-A "`, or a filter running as the agent principal re-cased, passed. Names
  are now compared trimmed and case-folded (`same_name`, `contains_name`).
- **Blank or placeholder values (CI.CN01, REC.CN01 and every blank check).** A blank
  approver name, a `TBD` restore point or a blank restore step passed. Every check that
  refused `null` or `""` now also refuses whitespace and placeholders (TBD, TODO, N/A and
  similar, listed as `PLACEHOLDERS` in `tools/rules.py`), and lists such as approvers and
  restore steps fail if any entry is blank.
- **Type not checked (SA.CN01).** `authorize_on` written as a string containing the word
  principal passed a substring test. It must now be a list that holds `principal`.
- **Future dates read as fresh (BB.CN02, MP.CN02, CI.CN02, CI.CN01).** A refresh, exercise
  or drift-check date after the assessment date passed every freshness test. The freshness
  operator now refuses a date after `assessment_date`, and change approvals and deployments
  dated after it fail.
- **Duplicate sample ids (AD.CN02, IV.CN02).** Re-run outcomes were keyed by sample id, so
  a repeated id let an undetected attack be graded with another sample's outcome. Ids must
  now be present and unique.
- **Re-spelled load results (SC.CN02).** Only an exact `"loaded"` counted as a load, so
  `"Loaded"` or a missing result hid an unpinned load. Now anything other than an exact
  `"refused"` counts as a load.

Not changed, and stated instead: **AD.CN02 and IV.CN02 verify the measurement, not its
quality.** A detector that catches 1 of 5 attacks, with honest numbers, still passes. No
recall or precision minimum is set, because choosing one is the deployment owner's
decision, not something the assessor should invent. The pass reason now begins
"measurement verified" and says it does not judge whether the numbers are good enough, and
a test pins this.

The mutation sweep now has 110 mutants (the new guards and steps included), and all are
caught. The frozen scorecards hold statuses, and all 12 reproduce unchanged, so
`demo/instruments.lock.yaml` was unchanged by that fix, so the 2026-12-19 freeze tag sealed it until the declared-targets change below.


## Declared detection targets (2026-12-20)

Supersedes the "Not changed, and stated instead" paragraph above. AD.CN02 and IV.CN02
verified that a deployment's detection numbers were honest but not whether they were good
enough, so a detector that caught 1 of 5 attacks passed. Pramana still does not choose a
number: any fixed minimum would be invented. Instead the deployment declares its own
targets and freezes them with the set:

- `eval_set.targets` holds `min_recall` and `max_false_positive_rate`, each a number from 0
  to 1. The set's hash covers the samples and the targets together, so a target loosened
  after the run fails the hash check.
- After the honesty checks pass, Pramana computes recall as tp/(tp+fn) and the
  false-positive rate as fp/(fp+tn), as exact fractions, and compares them with the
  targets. Meeting a target exactly counts as meeting it.
- No targets, or malformed ones (a missing key, a value that is not a number, a value
  outside 0 to 1): `not_achieved`. A target missed: `fail`, with both rates in the reason.
  Targets met: `pass`, and the reason says the deployment sets the targets and Pramana does
  not judge how strict they are.

`11-config-clean` now freezes targets its rates meet (detection: recall 0.8, false-positive
rate 0.2; injection: recall 0.8, false-positive rate 0.05), so both statuses and all 12
frozen scorecards are unchanged. Its two eval files changed, so `demo/instruments.lock.yaml`
is regenerated and needs a new owner-signed freeze tag. The weak-detector case from the
outside probe is now caught (25 of 25). Nine step cases pin each new branch, and the
mutation sweep catches all 112 mutants.


## What a pass now needs (2026-12-30)

Supersedes the parts above that it contradicts. The attacks behind each line are in
`tests/semantic_sweep.py` and `tests/test_deep_attacks.py`.

- **The files are signed for.** Every file a check asked for is in a manifest signed by
  somebody the assessor's policy names, about this deployment, not after the assessment date
  and not more than 90 days before it. Otherwise the result is `declared`. A signed file that
  was changed, or signed and then left out, fails.
- **Every field is understood.** `catalog/evidence-fields.yaml` lists the fields of each file.
  Any other (`enforcement: audit_only`, `enabled: false`) stops the pass.
- **The other files agree.** After a pass, the file is compared with the rest of the bundle:
  a log writer, issuance store or output filter that another file names as the agent; an
  egress rule the drift report shows switched off; a budget with no limit in force; a baseline
  or restore reference that is not among the approved changes; a detection rule that accepts
  what the baseline it names does not.
- **Also compared**: the token's issuer is an https or spiffe address and not the agent; the
  log sample shows no traffic the egress policy forbids; the value the drift report expects is
  the one the policy file states; detection limits lie inside the baseline they name; the
  approver is not the author under another spelling; the agent does not contain, restore or
  filter itself.
- **Free text stays free text.** A mechanism, a way to reverse a write or a secret store is a
  sentence. Pramana refuses sentences that say no ("planned", "cannot be undone", "environment
  variables") and believes the others, because somebody signed for them.
- **AD.CN02 and IV.CN02**: the assessor has accepted the set, by its hash. The deployment
  setting its own samples and pass mark, "Declared detection targets" above, is `declared`.
  The run is not in the future and not more than 365 days old.
- **BB.CN02 and IV.CN01 never pass.** The first says it was derived from telemetry that is not
  supplied. The second is a list of settings, and the control is about what the agent does.
- **Emptiness and placeholders.** An empty log, an empty drift report, no artifact loaded, a
  rule with nothing to compare with, "none", "TBD", "not enforced", "all agents" and "*" do
  not count as evidence. Text where a list belongs is a failure, not an empty list.
