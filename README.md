# Pramana

**Evidence-backed Zero-Trust maturity assessment for one AI-agent deployment.**

*Pramana* is Sanskrit for a means of valid proof - and the name is the whole design test. Pramana reads a deployment's own evidence and produces a **Foundation / Advanced / Optimized** scorecard where every rating points to the evidence that earned it. It is deterministic, it uses no LLM in any verdict, and it never treats missing evidence as a pass.

It is the **Assess** layer of a Zero-Trust-agent governance portfolio. It answers one question: *is this agent deployment built right, and what evidence proves its maturity?*

<!-- S8 canonical family block - owner-ratified LOCKED 2026-12-10. One identical block across every repo; one-liners verbatim, do not drift. -->
**The portfolio - seven repos, one idea:**
- **[yukti](https://github.com/Jiten76/yukti)** govern: catches an agent doing what it was never sanctioned to do (unsanctioned egress, excessive agency, identity fabrication), judged from the trace against a per-run task envelope.
- **[sakshi](https://github.com/Jiten76/sakshi)** attest: reconciles what an agent reported against what its environment independently proves.
- **pramana** (you are here) assess: deterministic Zero-Trust maturity scoring over real yukti/sakshi evidence.
- **[ai-security-lab](https://github.com/Jiten76/ai-security-lab)**: the adversarial agent scenarios the engine is tested against.
- **[yukti-validation](https://github.com/Jiten76/yukti-validation)**: independent N-version differential validation of the engine against code-blind oracles.
- **[evidence-anchors](https://github.com/Jiten76/evidence-anchors)**: out-of-band, signed tamper-evidence anchors.
- **[agentic-risk-portfolio](https://github.com/Jiten76/agentic-risk-portfolio)**: the risk-as-code portfolio, seeded, sealed, browser-re-checkable scenarios that crosswalk to a KRI catalog and export to OSCAL.

---

## What it is in one minute

- **Controls as code.** A catalog of **43 controls across 19 capability areas** and three maturity tiers, each control written in YAML against a JSON Schema contract. The catalog paraphrases Anthropic's *Zero Trust for AI Agents* (May 2026); every control cites the part, section and printed page it comes from. The 19 areas are Pramana's own finer-grained grouping: they refine the guide's 7 Part III capability sections, plus its Part IV supply-chain, credential, memory and measurement phases; the guide does not itself enumerate 19.
- **Barrier or friction.** Every control is tagged. A **barrier** fully mitigates a risk - within its stated enforcement boundary and assumptions, the bypass is *impossible, not merely tedious*; **friction** only raises the cost. Friction never counts toward a barrier requirement - 42 of the 43 controls are barriers, and the one friction control exists to prove that rule holds.
- **A deterministic assessor.** `tools/assess.py` reads an evidence bundle and machine-checks **38 of the 43** controls today, producing the scorecard. Same bundle in, same scorecard out - no network, no model, no randomness.
- **It re-verifies real evidence, not only fixtures.** Pramana ingests actual committed evidence ledgers from yukti (runtime) and Sakshi (attestation) and independently re-verifies their hash chains from the raw bytes - a checksum verifier on real data. Both real bundles shipped today rate **below Foundation**: only their log-integrity (and, for Sakshi, reconciliation) controls pass - from re-verified bytes - while identity, permission and retention are `not_achieved` for missing evidence. Scoring a real deployment *at* a tier awaits a pack that carries that evidence (see [Real evidence](#real-evidence-not-just-fixtures)).
- **Standards-native output.** The catalog and each scorecard export to **OSCAL 1.1.2** (NIST's machine-readable control language), validated against NIST's own published JSON Schema.

It is a *second line*: it **detects and reports**, it does not enforce. The verdict is a pure function of the evidence bytes; independent evidence always outweighs anything the agent says about itself.

---

## Honest limits (read these first)

Pramana is deliberately conservative about what it claims. The point is a trustworthy verdict, not a flattering one.

- **38 of 43 controls are machine-checked** in this build: the identity, permission and logging spine (checked on every pack), plus artifact digest pinning (`PRA.SC.CN01`) and second-line posture metrics (`PRA.MEA.CN01`, which can fail but not pass), which engage when a pack supplies an artifact manifest or a posture-metrics file, plus six checks read from a real Sakshi run pack: grant scope and expiry (`PRA.PS.CN01`, `PRA.PS.CN02`), attributable records and one-trace reconstruction (`PRA.TR.CN01`, `PRA.TR.CN02`), side effects bound to grants (`PRA.OC.CN02`) and an exercised stop with its dwell time (`PRA.RSP.CN02`). The rules for those six, and the verdicts derived before they were written, are in `EVIDENCE_CHECKS_SPEC.md`. Twenty more read a config or telemetry file when a pack supplies it: service and agent-to-agent authentication, the egress boundary and budgets, the behaviour baseline, deterministic alerting and its measured detection quality, containment, content and output boundaries, reviewed configuration and drift, the restore path, load-time artifact verification, managed and scanned secrets, and memory isolation and remediation. Each reads facts (a default action, a principal, a date) rather than a self-declared yes, cross-checks two files where they meet, and recomputes what it can instead of trusting the recorded value: it re-runs the deployment's deterministic detection rules and injection check over the frozen samples, re-hashes the evaluation sets, recomputes drift from the running and expected values, and scans the stored records for secret values itself. Their rules and verdicts are in `CONFIG_CHECKS_SPEC.md`; two synthetic bundles show them, one clean and one with an evasion per control. These twenty have not yet been run on a real deployment's files. The other 5 need a human judgment (an accountable owner, a reviewed policy, a tested restore, a third-party agent inventory, report-only composites) and are reported under `catalog_coverage` as awaiting a signed attestation check. They are **never silently marked passed**.
- **Absence of evidence is reported, never assumed.** A control whose evidence is missing is `not_achieved`, not a pass. A real run can score *below Foundation* with higher-tier controls passing, because a passing Advanced control never lifts a failed Foundation gate.
- **A pass needs somebody outside the deployment to vouch for the evidence.** Anyone can write a file that says the right things. Whoever collects the evidence signs a manifest of the files, naming the deployment and the day (`tools/manifest.py`). The assessor's policy (`catalog/assessor-policy.yaml`, never read from the bundle) says whose signature counts, how old evidence may be, the shortest log retention accepted, and which evaluation sets are accepted. Content that meets a check without that is reported as `declared`, which never counts toward a tier. A signature says who to ask. It does not make the signer honest.
- **Three controls never pass from the evidence format as it is**: `PRA.BB.CN02` (a baseline derived from telemetry: the telemetry is not supplied), `PRA.IV.CN01` (instructions inside content are not followed: settings cannot show it) and `PRA.MEA.CN01` (posture metrics: typed in, with nothing to compute them from). They can fail or be not achieved. The booleans in `claim-mapping.json` no longer pass `PRA.ID.CN03` either; a signed, current attestation does.
- **What can still be faked.** A trusted signer who lies; a call that every record leaves out; two log writers who work together. Pramana cannot tell how many other runs there were. It reports the limits a deployment chose for its budgets and its baseline, and does not judge whether they are strict enough. `tests/semantic_sweep.py` holds the ways of misleading it that were tried.
- **Detection and injection quality is judged only on a set the assessor has accepted.** `PRA.AD.CN02` and `PRA.IV.CN02` re-run the deployment's checks over its frozen samples, confirm the recorded counts, and compare the measured rates with the targets hashed into the set. The samples and the targets are chosen by whoever wrote the set, so the assessor lists the hash of each set it accepts (`accepted_eval_sets`). A set that is not listed is `declared`, not a pass.
- **Config evidence shows design, not operating effectiveness.** Proving a control *operates* needs telemetry or an attestation/evidence pack.
- **Delegation narrowing (`PRA.PM.CN02`) is checked on real evidence.** On a Sakshi live-run pack it re-checks every delegation edge from the pack alone, without importing Yukti or Sakshi and without trusting the engine's own verdict on the edge: both agents' envelopes must be in the pack, each declared by an operator rather than an agent, the delegation must have gone through the governed path, and the child's declared envelope must sit inside the parent's on every dimension. `tests/fixtures/` holds two such packs, written by the Sakshi harness with the real Yukti engine and a scripted model: one where the sub-agent was declared narrower (pass) and one where it was declared with an outbound host the parent never had (fail, naming the dimension). Editing a pack to hide a widening breaks its hash chain. The two demo bundles carry no delegation edges, so there it still returns `not_achieved`. `demo/live/live-sakshi-delegation` is a pack from a real Claude model run (Sakshi's delegation set, attempt 1, recorded under Yukti 0.7.1), and `PRA.PM.CN02` passes on it. Both real-model packs also pass `PRA.TR.CN01`: every engine decision names its agent and carries its time. The earlier recordings of these sets failed that check, and Sakshi 0.2.0 fixed the cause by asking Yukti before each action. Yukti's answer is recorded only; it is not shown to the agent and does not stop the action.
- **Tier boundaries follow one vendor's framework** (Anthropic, May 2026). Where Pramana deliberately departs - e.g. it requires an independent append-only log at Foundation, which the guide places at Advanced - the departure is documented on that control, not hidden.
- **It assesses one deployment at a time.** There is no fleet view, no trend, no scoring across deployments.
- **A score is about controls, not about conduct.** A deployment can score well while one of its agents misbehaves in a run. Whether the records of one run agree with each other is a separate check, `tools/same_story.py`, and it changes no score.
- **This is version 0.2.0, and it is still early software. The source is open-licensed under Apache-2.0** (see `LICENSE`), matching yukti and the portfolio index. `AUTHORS.md` records ownership.

---

## Real evidence, not just fixtures

Most of the demo bundles are synthetic fixtures (benign, no real secrets). But Pramana also re-verifies and scores **real committed evidence** produced by other tools in the portfolio, so its verdicts rest on bytes those systems actually emitted:

- `tools/ingest.py` reads an actual hash-chained evidence ledger (yukti's run ledger, or a Sakshi evidence pack), **verifies it independently** - the chain scheme is re-derived in `tools/evidence_chain.py`, never by importing the tool that wrote it, because trusting a system's own verifier to vouch for the system is not independent evidence - and verifies the recomputed chain tip against an **out-of-band signature** the pack holder cannot forge, fail-closed: either a detached SSH signature over the tip (`TIP_ANCHOR.json`, namespace `yukti-evidence-tip`) or an SSH-signed git tag whose message records it (namespace `git`), each checked against a pinned trust-root key. That key is published once, alongside the signed anchors, in [`github.com/Jiten76/evidence-anchors`](https://github.com/Jiten76/evidence-anchors) - an append-only repo carrying an `allowed_signers` file (the trust root) and a `ssh-keygen -Y verify` recipe - so an independent auditor can re-verify the published anchors with nothing but that one repo and no separate key handoff. Pramana itself does not depend on it at runtime: it pins the same key in-tree (`tools/evidence_chain.py`, spec §6) and verifies the in-bundle anchor **offline, with no network call**. A bare in-pack tip is only a self-consistency reference, never an anchor; a bundle with no signature is reported `unanchored`, not passed off as anchored. It refuses to stage anything that does not verify.
- The assessor then scores the real bundle. Where a control passes, the pass traces to the re-verified bytes: for example, the log-integrity control passes only because the committed chain re-computes to its published tip. Tamper one byte and the pass flips to a failure (there is a test for exactly this).

The two real bundles shipped today both rate **below Foundation** - honestly. Their log-integrity (and, for the Sakshi pack, reconciliation-against-an-independent-source) controls pass from re-verified evidence, while identity, permission and retention controls are `not_achieved` because these purpose-built packs do not carry that evidence. That is the method working: it reports exactly what the evidence proves.

---

## Quick start

Needs Python 3 and PyYAML. Verifying a real evidence ledger's out-of-band anchor (`tools/ingest.py --verify`) also needs `ssh-keygen` (OpenSSH): without it the anchor check fails closed with a clear message, never a pass. `jsonschema` is optional (used for the full OSCAL and catalog schema checks; structural checks run without it). The tools install nothing on their own.

```bash
# Assess a single evidence bundle and print its scorecard. The demo policy vouches for the
# demo bundles; without --policy the default one is used, and nothing in them earns a pass
python3 tools/assess.py demo/bundles/01-foundation-clean --policy demo/assessor-policy.yaml

# Sign the manifest of a folder of evidence you collected
python3 tools/manifest.py <folder> --subject <deployment> --identity <you@where> --key <ssh key>

# Reproduce every frozen demo scorecard and confirm determinism
python3 tools/assess.py --verify

# Validate the control catalog against its schema
python3 tools/validate.py

# See a real catch end to end, offline: re-verify two real-model run packs against the
# pinned trust root, then show the declared limits, what the independent logs saw,
# Yukti's decisions and when it was asked, Sakshi's verdict, and the Pramana score
python3 tools/catch.py

# Independently verify a REAL evidence ledger (no staging)
python3 tools/ingest.py --verify <ledger.jsonl> --tip <PUBLISHED_TIP.txt>

# Read the raw records of one run side by side: do Yukti, the gateway, Sakshi and Anumati
# tell the same story about every call? Changes no score; the file says what it cannot see
python3 tools/same_story.py <folder> --relay <gateway name at Yukti>

# Export the catalog and a scorecard to OSCAL 1.1.2, then validate the output
python3 tools/oscal_export.py
python3 tools/oscal_validate.py

# Run the full test suite (217 tests; standalone, or under pytest)
python3 -m pytest tests/

# Try to get a pass that is not deserved: evidence changed, then hashed and signed again
python3 tests/semantic_sweep.py --cases 3000

# Take each guard out in turn and see that something notices (some minutes)
python3 tests/guard_sweep.py

# Gate the README's headline numbers against the sealed sources (no hand-typed drift)
python3 tools/check_numbers.py
```

---

## How it fits together

```
catalog/zta-controls.yaml   the 43 controls as code (source of truth)
schema/control.schema.json  the contract the catalog is validated against
tools/assess.py             the deterministic assessor (bundle -> scorecard)
tools/standing.py           who vouches for the evidence, for which deployment, how old it is
tools/manifest.py           signs the manifest of a folder of evidence
catalog/assessor-policy.yaml  what the assessor decides; never read from the bundle
catalog/evidence-fields.yaml  the fields each check understands; an unknown one stops a pass
tools/checks.py             the per-control checks (38 machine-checked today)
catalog/rules.yaml          checks written as data, run by tools/rules.py (17 of the 38)
tools/evidence_chain.py     independent re-derivation of the yukti/Sakshi chain scheme
tools/ingest.py             ingest + verify a real evidence ledger into a bundle
tools/catch.py              one-command catch report over real live-run bundles
tools/same_story.py         do the four tools' records of one run agree?
tools/oscal_export.py       emit OSCAL 1.1.2 catalog + assessment-plan + results
tools/validate.py           catalog validator (dependency-light)
demo/bundles/               synthetic evidence bundles (the fixtures)
demo/expected/              their scorecards (reproduced byte for byte on every run)
demo/live/                  real ingested bundles + their expected scorecards
oscal/                      the emitted OSCAL documents
tests/                      acceptance + unit tests (run standalone or under pytest)
DECISIONS.md                the full build log and every decision, dated
```

### Why the verdicts are trustworthy

- **Deterministic, not fitted.** The synthetic bundles' expected scorecards (`demo/expected/`) reproduce byte for byte on every run, and the real bundles are scored from independently re-verified hash chains, not from the bundle names, so the verdicts are not fitted to what they grade. (The expected scorecards and fixtures are hashed in `demo/instruments.lock.yaml`, which the owner signs with the trust-root key and anchors as an SSH-signed `freeze-instruments` git tag (re-cut on any intended change to the instruments), so from that public point the oracle is tamper-evident and anyone can verify it offline. That proves the oracle is **frozen and independent, not that it predated the assessor** - for a clean-snapshot repo that ordering is not cryptographically provable, so the credibility rests on a locked, signed oracle the assessor must reproduce.)
- **Checks read bytes, not self-reports.** Each check asserts from the raw evidence - a verified hash chain, a parsed allow-list, a real reconciliation join. Config files are still the deployment's own statement: the check compares each with the other files, and the signed manifest says who collected it (`HARDENING_SPEC.md`, and `DECISIONS.md` for 2026-12-30).
- **No LLM anywhere in the decision path.** Every check is a mechanical assertion.

---

## Details (for the standards-minded)

- **Framework.** Paraphrases Anthropic, *Zero Trust for AI Agents* (May 2026): its three tiers (**Foundation / Advanced / Optimized**, adopted verbatim and verified against the source), seven capability sections, and the supply-chain / credentials / memory / measurement phases. The guide is pinned in the catalog (`metadata.framework_source`: canonical URL + published + retrieval date; the PDF's sha256 is a one-time owner pin).
- **ID grammar.** `PRA.<area>.CN<NN>`, aligned to the FINOS Common Cloud Controls field vocabulary (group, objective, assessment-requirements, threats, guidelines). Pramana reuses the CCC record shape; it is **not** FINOS CCC and lives in its own namespace.
- **Crosswalks.** Controls carry guideline references (NIST SP 800-207, NIST SP 800-53 Rev 5, OWASP LLM 2026 - the cited LLM01/02/03/04/06/09 codes confirmed against the 2026 edition - and, narrowly, SR 11-7 (model-risk governance) scoped to the single model identity/version-provenance control) and threat references to the portfolio's risk patterns.
- **OSCAL.** `tools/oscal_export.py` emits a catalog, an assessment-plan (with the no-SSP simplification disclosed, not hidden) and an assessment-results document. Output is byte-reproducible (fixed build clock, `uuid5` identifiers) and validated against NIST's published OSCAL 1.1.2 JSON Schema by `tools/oscal_validate.py`.

---

## Status

Stages 1–5 complete (catalog, frozen demo instruments, the deterministic assessor, full catalog breadth, OSCAL export) plus the real-evidence ingest path. Next: an optional Gemara (FINOS-native) export to weigh alongside OSCAL. The dated build log is in [DECISIONS.md](DECISIONS.md).

Part of a Zero-Trust-agent governance portfolio by Jitendraa Joshii ([github.com/Jiten76](https://github.com/Jiten76)). Built with Claude under the owner's direction and review.
