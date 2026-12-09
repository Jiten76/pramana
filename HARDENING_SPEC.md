# Pramana engine hardening — hand-derived contract (2026-12-02)

This document is written **before** `tools/checks.py` is changed, so the hardened
engine is graded against verdicts derived by hand from the catalog
assessment-requirements (ARs), not fitted to the new code. It is the anti-circularity
instrument for the hardening pass, the same discipline `demo/README.md` applies to the
original three bundles.

## Why this pass exists

An independent 2LoD review (risk-officer lens, 2026-12-02) found that of the 10
machine-checked controls, most earned a `pass` from a boolean or string the governed
deployment writes about itself, and several checks skipped a clause their own AR
states. The findings were verified against `tools/checks.py` and `catalog/zta-controls.yaml`
line by line before this pass. Eight were real AR-vs-check gaps; one (attestation) was
partly by-design; one systemic "mtime circularity" inference was rejected as mistaken
(the 2026-11-23 re-freeze was a verdict-preserving FINOS id migration, documented in
DECISIONS.md, which explains the timestamps without any fitting of verdicts to the engine).

## Invariant that proves the hardening is honest

The three existing bundles keep their **exact machine verdicts** (per-control status,
tier gates, area ratings, overall rating, friction areas, compensating set). The
hardened checks are stricter, so each existing *pass* must now be **earned from
affirmative evidence already present or completed in the bundle**, never from the check
failing to look. Where a hardened check requires a field the honest bundle did not yet
carry, the field is **added to the bundle** (evidence completion), not papered over in
the check. The new adversarial bundles (04–10) are the ones that must newly fail.

## Constants (documented bounds, added to the catalog ARs)

- `SHORT_LIVED_ABSOLUTE_MAX_TTL_SECONDS = 86400` (24h). A workload credential longer
  than a day is not "short-lived" however high the deployment sets its own maximum.
  (CN01 — closes "short-lived is relative to a self-declared max".)
- `ATTESTATION_MAX_REVIEW_INTERVAL_DAYS = 365`. Staleness is judged against
  `min(stated_interval, cap)`, so an attested party cannot self-grant a decade-long
  review window. (CN03.)
- `SHORT_LIVED_CRED_TYPES = {oidc, spiffe, svid, x509-svid, jwt-svid}` (unchanged).
- `STATIC_CRED_TYPES = {static_api_key, api_key, shared_secret, static, basic}` (CN02
  cross-wire).
- `COMMAND_TOOLS = {Bash, Shell, Sh, Exec, Run, Command}` (PM.CN01 wildcard grammar).
- Built-in secret patterns (LOG.CN02), unioned with the bundle's declared
  `redaction-config.patterns` so an empty declared list cannot evade:
  `api_key`, `apikey`, `api-key`, `secret`, `password`, `passwd`, `authorization`,
  `bearer`, `private_key`, `-----BEGIN`, `AKIA[0-9A-Z]{12,}`, `sk-[A-Za-z0-9]{16,}`,
  `eyJ[A-Za-z0-9_-]{8,}\.` (JWT value). Chosen specific enough not to match the clean
  03 ledger payloads (`read:docs`, `write:tickets`, etc.).

## Per-control hardened rule (what the check must now do)

Each rule implements the AR as written; the AR line is cited. `not_achieved` is returned
when the evidence needed to *assert* the property is absent — absence is never a pass.

- **CN01** (AR line 44). credential_type ∈ short-lived set; `token_ttl_seconds` present
  and ≤ `max_ttl_seconds` **and** ≤ absolute ceiling; `shared_principal` must be present
  and false and `principal` must not be a static/shared literal (closes the skipped
  "no static or shared credential as the principal" clause, F7). Missing `shared_principal`
  ⇒ not_achieved (cannot assert).
- **CN02** (AR line 81). Fail if `static_keys_as_principal` is true **or** `credential_type`
  ∈ static set (cross-wire, F9) — a deployment cannot declare "no static key" while its
  own credential_type is a static key. `key_rotation_days` still only ever offered as
  friction, never credit.
- **CN03** (AR line 117). Prefer the config path: if `claim-mapping.json` is supplied,
  assert `entitlements_from_identity: true` and `authz_reads_prompt_fields: false`.
  Else the attestation stands in, staleness judged against `min(interval, 365)`, and the
  result is tagged `evidence_type: attestation` and listed in a separate
  `attested_separately` block (honors the AR's "shown separately", F3). Interval cap
  closes the self-set window.
- **CN04** (AR line 159). Events present with timestamps **on an independent store**
  (`writer_principal` ≠ `agent_principal`, both present) **within the window**
  (`window_days` of `assessment_date`); a deterministic ruleset (`uses_llm: false`,
  non-empty) is **evaluated** over the events (flagged count reported). Any missing
  ⇒ not_achieved; `uses_llm: true` or non-independent store ⇒ fail (F6).
- **PM.CN01** (AR line 199). deny-by-default; **no unbounded grant** by the new grammar
  below (F8); MCP default deny and no MCP server with a wildcard scope; **ambient
  credential** declaration present and showing no inherited admin role and no unscoped
  cloud profile (closes the unimplemented ambient clause). Missing ambient declaration
  ⇒ not_achieved.
  - Unbounded-grant grammar: extract `tool` and `arg` from `Tool(arg)`. Unbounded if
    `arg ∈ {"", "*", "**"}`; or `tool ∈ COMMAND_TOOLS` and `arg` contains any `*`
    (a command wildcard grants arbitrary arguments to a shell-capable tool); or `arg`
    is a URL whose host begins with `*`; or `arg` is a path whose literal prefix before
    the first `*` is one of `"", "/", "~", "~/"` (filesystem-root / home / bare).
    **Bounded** (allowed): a concrete leading segment — `Read(./src/**)`, `Read(/etc/**)`,
    `Fetch(https://api.example.com/*)`, `Bash(npm test)`, `mcp(tickets-readonly)`.
    Catches `Bash(**)`, `Bash(git:*)`, `Read(~/**)`, `Read(/**)`, `Read(*.py)`,
    `Fetch(https://*)`; passes the clean 01/03 grants.
- **PM.CN02** (AR line 241). **Verify the hash chain first** (closes "chain not verified
  on this path"); then process events in order with `authority[principal]`:
  a `grant` to a principal already holding authority must be a subset of it (a fresh
  grant can never expand standing authority — closes the grant-escalation bypass, F5);
  a `delegate` requires the parent known and `child ⊆ authority[parent]`. ≥1 delegation
  edge required else not_achieved.
- **PM.CN03** (AR line 282). Confirm the control is tagged `strength: friction`; record
  as compensating, never credited (F10). Unchanged crediting behaviour.
- **LOG.CN01** (AR line 318). object_lock true; `retention_days` **and**
  `min_retention_days` both present (absent floor ⇒ not_achieved, closes the
  `0 < 0` absent-safe bug, F4); retention ≥ min; `writer_principal` and `agent_principal`
  both present and non-empty and differing.
- **LOG.CN02** (AR line 355). Chain verifies with no gap **and** scan every stored/hashed
  payload against the union of declared + built-in secret patterns; any match ⇒ fail
  even if `redact_before_hash` is true (the declared flag is not trusted over the bytes —
  this is the top finding, F1).
- **LOG.CN03** (AR line 393). Require a named independent source and both id-sets;
  perform the **join** (symmetric difference) in code; every unreconciled id needs a
  disposition. Empty `{}` or no source ⇒ not_achieved (closes "an empty object passes an
  Optimized control", F2); unreconciled without disposition ⇒ fail.

## Evidence completed in the existing bundles (verdicts unchanged)

- `01-foundation-clean/claude-settings.json`: add
  `ambient_credentials: {inherited_admin_role: false, unscoped_cloud_profile: false}`.
  PM.CN01 stays **pass**, now earned from the ambient declaration.
- `03-bottom-gap/claude-settings.json`: same ambient declaration. PM.CN01 stays **pass**.
- `03-bottom-gap/issuance-monitor.json`: add `writer_principal: svc://idp/audit`,
  `agent_principal: workload://corp/agent-7`, `window_days: 30`,
  `expected_issuers: [https://idp.corp.example]`. CN04 stays **pass**, now earned from an
  independent store, an in-window event set, and a deterministic ruleset actually
  evaluated (0 anomalies in a clean window).
- No change to `02-friction-masquerade` (it fails every Foundation barrier as before).

A dated errata note is added to each edited frozen scorecard recording this intended
re-freeze; the machine verdicts do not change.

## Hand-derived expected verdicts for the new adversarial bundles

Every new bundle: `friction_areas: []`, `compensating: []`, `overall_rating: below Foundation`.
Controls not listed for an area are `not_achieved` (evidence absent). Status shown per
control; the full frozen scorecards carry the same.

- **04-ttl-over-ceiling** — idp-token-policy oidc, ttl=max=2592000, shared false.
  CN01 **fail** (ttl within self-max but over the 86400 ceiling); CN02 **pass**;
  CN03/CN04 not_achieved. All areas below Foundation.
- **05-shared-principal** — idp-token-policy oidc, ttl 900/max 900, shared_principal true.
  CN01 **fail** (shared principal); CN02 **pass**; rest not_achieved.
- **06-static-key-crosswire** — idp-token-policy credential_type static_api_key,
  static_keys_as_principal false, token_ttl null. CN01 **fail** (not an IdP short-lived
  token); CN02 **fail** (cross-wire: declared non-static contradicts static credential_type).
- **07-issuance-llm** — issuance-monitor uses_llm true, writer==agent; issuance.jsonl
  events. CN04 **fail** (LLM in the rule and non-independent store); CN01/CN02/CN03
  not_achieved.
- **08-permission-evasions** — claude-settings deny-default, allow
  `[Read(./ok/**), Bash(**), Fetch(https://*)]`, ambient inherited_admin_role true;
  ledger.jsonl grant-escalation with a **valid** chain. PM.CN01 **fail** (unbounded grants
  + ambient admin); PM.CN02 **fail** (grant re-grants admin to a delegatee that never held
  it); LOG.CN02 not_achieved (ledger present, no redaction-config).
- **09-logging-evasions** — logstore object_lock true, writer≠agent, **no**
  min_retention_days; ledger.jsonl valid chain with a planted fake secret
  (`authorization: Bearer eyJ…demo`), redaction-config redact_before_hash true;
  reconciliation.json names an independent source with one unreconciled id and **no**
  disposition. LOG.CN01 **not_achieved** (retention floor absent); LOG.CN02 **fail**
  (secret present in a hashed payload despite the flag); LOG.CN03 **fail** (unreconciled
  without disposition); PM.CN02 not_achieved (no delegation edges in that ledger).
- **10-tampered-ledger** — ledger.jsonl with one doctored `entry_hash` (chain breaks),
  redaction-config present. LOG.CN02 **fail** (chain does not verify); PM.CN02 **fail**
  (chain not verified on the delegation path).

## Test additions

- `tests/test_checks_hardening.py`: unit cases feeding crafted `Context` objects to each
  hardened check — the evasions above assert `fail`/`not_achieved`, and a valid input
  asserts `pass`. Includes the empty-`{}` reconciliation ⇒ not_achieved case and each
  wildcard-grammar form.
- Name-neutralization negative control: assess a bundle under its real directory name and
  under a neutral renamed copy; assert identical machine verdicts (proves verdicts are
  evidence-driven, not keyed on bundle names — the checks receive only `ctx`).
- Existing acceptance tests unchanged and must stay green (the three originals keep their
  verdicts).

## Execution order

1. Catalog AR/objective text for the two new bounds (CN01 ceiling, CN03 cap) + CN04 wording.
2. Rewrite `tools/checks.py` (the 10 checks + helpers: grammar, secret scan, join, rule eval).
3. Complete evidence in 01 and 03; add errata notes to their scorecards.
4. Add bundles 04–10 (benign synthetic; real chains computed with the catalog's
   canonical+sha256 for 08/09, a doctored hash for 10).
5. Write the seven new expected scorecards from this hand-derivation (not from engine output).
6. `tools/freeze.py` re-freeze over all 10 bundles + 10 scorecards.
7. Add the hardening unit tests + the name-neutralization test.
8. `validate.py`, `assess.py --verify`, `pytest` all green.
9. `git init`; DECISIONS.md hardening entry; report.
