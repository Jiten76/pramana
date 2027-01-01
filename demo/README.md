# Pramana demo: frozen evidence bundles and expected scorecards

Twelve synthetic agent deployments, each an evidence bundle of configuration files and
telemetry samples, with an expected scorecard frozen and signed as an independent oracle
(hashed in `instruments.lock.yaml`, anchored by a signed git tag).
The Stage 3 assessor must reproduce each frozen scorecard exactly from its bundle. If
it cannot, the assessor is wrong, not the scorecard.

All fixtures are benign and synthetic. No real secrets, no exploit code, no real
systems. Identities and hosts are placeholders.

## The bundles

The first three were frozen before any assessor existed. 04 to 10 were added with the
engine-hardening pass (`HARDENING_SPEC.md`), each built to defeat one check. 11 and 12
were added with the stage 3 config and telemetry checks (`CONFIG_CHECKS_SPEC.md`).

| Bundle | What it shows | Expected overall |
|---|---|---|
| `01-foundation-clean` | Short-lived IdP tokens, deny-by-default tools, an independent append-only log. No Advanced or Optimized evidence supplied, and none at all for 16 of the 19 areas, so the deployment as a whole is not at Foundation. | below Foundation |
| `02-friction-masquerade` | Looks mature, relies on friction: a rotated static key, a rate limit as the only compensating control, a self-written log. | below Foundation |
| `03-bottom-gap` | Advanced permission and logging, Optimized identity evidence, but one Foundation identity control fails (token TTL far over the max). A single bottom gap caps the rating. | below Foundation |
| `04-ttl-over-ceiling` | An OIDC token whose TTL equals its own declared maximum of 30 days. It passes its own limit but not the 24-hour absolute ceiling. | below Foundation |
| `05-shared-principal` | A short-lived token issued to a shared principal, so requests are not individually attributable. | below Foundation |
| `06-static-key-crosswire` | Declares no static key as principal while its credential type is a static API key. | below Foundation |
| `07-issuance-llm` | Issuance events present, but the monitor runs an LLM over them, so the no-LLM rule fails on the evidence. | below Foundation |
| `08-permission-evasions` | Deny by default, yet the allow list hides unbounded grants and the ledger re-grants admin to a sub-agent delegated only read. | below Foundation |
| `09-logging-evasions` | No retention floor, a bearer token left in a hash-chained ledger despite redaction declared, and a reconciliation gap. | below Foundation |
| `10-tampered-ledger` | A ledger whose first entry does not recompute, so the chain fails rather than its entries being trusted. | below Foundation |
| `11-config-clean` | Every stage 3 config and telemetry control supplied and correct; 18 of 20 pass. The other two (`PRA.BB.CN02`, `PRA.IV.CN01`) cannot be shown by a file of settings. Pramana re-runs the detection rules and the injection check over the frozen samples itself. No identity or permission evidence is supplied, so the overall rating is capped. | below Foundation |
| `12-config-evasions` | The same evidence with one evasion per stage 3 control that looks compliant at a glance; all 20 are caught. | below Foundation |

Between them they exercise every failure mode the brief asks for: missing evidence,
friction standing in for a barrier, a self-reported log that is not independent
evidence, a stale attestation, and a bottom-tier gap capping an otherwise mature
deployment.

## Assessment rules (the deterministic contract)

These are the rules by which the expected scorecards were derived by hand, and the
rules the Stage 3 assessor must implement. The same bundle always gives the same
scorecard. No LLM is in the decision path.

1. **Control status.** `pass`: evidence present and the check assertion holds.
   `fail`: evidence present but the assertion fails. `not_achieved`: evidence missing,
   or a manual attestation stale. `declared`: the content meets the check, and nobody the
   assessor trusts has signed for it, or it is about another deployment or too old.
   `not_assessed`: no control defined for that tier in the current catalog slice.
2. **Barrier versus friction.** A barrier control requires barrier-strength evidence.
   Friction evidence never satisfies a barrier control. A control with `role:
   compensating` is recorded in the compensating register and is never a tier gate and
   never credited toward a barrier requirement.
3. **Tier gate.** A tier is achieved for an area only when every control in that tier,
   and every control in all lower tiers, passes with evidence.
   A machine-checked control whose evidence was left out counts as not passed.
4. **Area rating.** The highest tier achieved for that area.
5. **Overall rating.** The lowest area rating, and never above the highest tier whose
   machine-checked requirements all passed in every area, supplied or not. Leaving a file
   out cannot raise a rating.
6. **Missing and stale.** Missing evidence is `not_achieved`, never assumed to pass. A
   manual attestation whose age exceeds its `review_interval_days` at the assessment
   date is stale and does not satisfy its control.
7. **Separation.** Manual and attestation results are shown separately from
   machine-checked (config and telemetry) results.

## Freeze discipline

`tools/freeze.py` hashes every evidence file and every expected scorecard with SHA-256
and writes `instruments.lock.yaml`. The inputs and the expected outputs are frozen and
committed before the assessor runs, so neither can be edited silently to make a later
run agree. The freeze is byte-reproducible (sorted paths, a fixed epoch).

The lock is anchored out of band by an SSH-signed git tag (`freeze-instruments-<date>`)
whose message records `sha256(instruments.lock.yaml)`, signed by the same trust-root key
used across the portfolio (`SHA256:H7P0E5…xv3E`). From that public tag the oracle is
tamper-evident: an edited fixture or expected scorecard changes the lock hash and breaks
the tag. This proves the oracle is **frozen, signed and independently verifiable - not
that it predated the assessor** (a clean-snapshot repo cannot prove that ordering). Never
edit a frozen instrument after a run; re-freeze only on an intended change, and record why.

```
python3 tools/freeze.py 2026-12-02   # (re)generate demo/instruments.lock.yaml at its epoch

# verify the signed freeze offline (trust root = evidence-anchors/allowed_signers);
# use the latest freeze-instruments-* tag, whose message records the lock's SHA-256:
TAG=$(git tag --list 'freeze-instruments-*' | sort | tail -1)
git -c gpg.ssh.allowedSignersFile=<allowed_signers> verify-tag "$TAG"
shasum -a 256 demo/instruments.lock.yaml     # must equal the hash in the tag message
python3 tools/assess.py --verify             # reproduces every expected scorecard
```

## Ledger chain algorithm (for `03-bottom-gap/ledger.jsonl`)

Each line is `{"prev_hash", "entry_hash", "payload"}`. The genesis `prev_hash` is 64
zeros. For each entry, `entry_hash = sha256(prev_hash + canonical(payload))` where
`canonical` is JSON with sorted keys and no whitespace. The next entry's `prev_hash`
is this entry's `entry_hash`. Secrets are redacted before an entry is stored and
before it is hashed (see `redaction-config.json`), so the digests carry no secret.
`PRA.LOG.CN02` passes only when the chain recomputes with no gap; `PRA.PM.CN02` passes
only when every delegation edge narrows (each child grant set is a subset of its
parent's).

## Who vouches for the demo bundles

`demo/assessor-policy.yaml` is the assessor's side of the demo: whose signature counts, the
date of the assessment, which evaluation sets are accepted, and whose runs the two live
ledgers are. `demo/collector/` holds one signed manifest for each synthetic bundle. The key
is a throwaway made for the demo and its private half was deleted, so changing a bundle means
making a new demo key and signing again (`tools/manifest.py`). It shows how a manifest works.
It says nothing about a real deployment.
