# Verify Pramana yourself

This page lets someone who has never seen this repo confirm, from a fresh clone, that
Pramana is what it claims to be. It takes about 10 minutes and needs only `git`,
`python3`, `ssh-keygen` (OpenSSH, for the signature check), and a network connection to
download the published trust root once.

You will confirm four things:

1. The frozen oracle (the expected scorecards and fixtures) is sealed by a signature from
   Pramana's published trust-root key, so it cannot have been edited after the fact.
2. The full test suite passes.
3. The deterministic assessor reproduces every frozen scorecard exactly.
4. A barrier control fails closed: an intact but unanchored real ledger is refused, not
   passed.

Every command below is copy-pasteable and shows the output you should see.

## 0. Fresh clone and dependencies

```bash
git clone https://github.com/Jiten76/pramana.git
cd pramana
python3 -m venv .venv && . .venv/bin/activate
pip install pyyaml jsonschema pytest
```

PyYAML is the only runtime dependency; `jsonschema` and `pytest` are only for the test
suite in step 2. Expected: all install without error.

## 1. Confirm the frozen oracle is signed by the published trust root

The expected scorecards and fixtures are hashed into `demo/instruments.lock.yaml`. The
owner seals that file with an SSH signature, published as a git tag whose message records
the file's SHA-256. The trust-root public key lives in one public place: the
`evidence-anchors` repo. Download it, then verify the tag.

```bash
curl -fsSL -o /tmp/pramana_allowed_signers https://raw.githubusercontent.com/Jiten76/evidence-anchors/main/allowed_signers
TAG=$(git tag --list 'freeze-instruments-*' | sort | tail -1)
echo "tag: $TAG"
git -c gpg.ssh.allowedSignersFile=/tmp/pramana_allowed_signers verify-tag "$TAG"
```

Expected output:

```
tag: freeze-instruments-2026-12-30
Good "git" signature for 34012423+Jiten76@users.noreply.github.com with ED25519 key SHA256:H7P0E5VGLTFE3/1sLrzFUiwXZ0q9FZ6Jyklpz0+xv3E
```

The key fingerprint in that line must equal `SHA256:H7P0E5VGLTFE3/1sLrzFUiwXZ0q9FZ6Jyklpz0+xv3E`,
the pinned trust root. Now confirm the lock file on disk is the exact file that signature
covers:

```bash
shasum -a 256 demo/instruments.lock.yaml
```

(Linux: `sha256sum demo/instruments.lock.yaml`.) Expected: this SHA-256 is the one
recorded in the tag message, which you can read in full with `git tag -v "$TAG"`:

```
9820d1e6a06423fc82b97d884cc9c3c6ff8fbaa002102ffa88aab4cf1703d7fb  demo/instruments.lock.yaml
```

Last, confirm that the files on disk are the ones the lock names:

```bash
python3 tools/freeze.py --check
```

Expected:

```
every instrument on disk is the one in the lock
```

If all three match, the oracle you are about to reproduce is the sealed, signed one, byte for
byte. If the newest tag is `freeze-instruments-2026-12-20`, the owner has not yet signed the
lock of 2026-12-30: that older tag seals the older lock file, and the two hashes differ.

## 2. Run the test suite

```bash
python3 -m pytest tests/ -q
```

Expected (last line):

```
217 passed
```

No pytest installed? Each test file also runs standalone, for example
`python3 tests/test_assessor.py`.

## 3. Reproduce every frozen scorecard

```bash
python3 tools/assess.py --verify
```

This re-runs the deterministic assessor over every demo bundle and compares the result to
the frozen scorecard. Expected (last line):

```
  RESULT: PASS
```

## 4. Watch a barrier control fail closed

Pramana never treats missing evidence as a pass. Point the verifier at a real, intact
evidence ledger but give it no out-of-band anchor:

```bash
python3 tools/ingest.py --verify demo/live/live-sakshi-notes/ledger.jsonl; echo "exit=$?"
```

Expected (the chain is intact, but with no signed anchor the barrier control is refused,
not passed):

```
  out-of-band anchor: UNANCHORED
    no signed out-of-band anchor in this bundle
  result: CHAIN INTACT, NOT out-of-band anchored - chain-integrity only, not an attestation; barrier controls (LOG.CN02) will not pass
exit=1
```

The non-zero exit is the point: an intact chain with no signed anchor cannot earn a
barrier-strength pass. (Tamper instead, by editing any byte of that `ledger.jsonl`, and
the same verifier refuses to stage it at all.)

## What you just proved

- The frozen oracle is sealed by Pramana's published trust-root key and matches on disk
  (step 1), so the scorecards it reproduces are not fitted after the fact.
- The suite passes and the assessor reproduces every frozen scorecard deterministically
  (steps 2 and 3).
- A barrier control fails closed on insufficient evidence (step 4).

What this does not prove: that Pramana cannot be misled. `python3 tests/semantic_sweep.py`
tries the known ways, and the README lists what can still be faked.

No step trusts Pramana's own say-so: the oracle is checked against an independent
signature, and the real ledger is re-verified from its raw bytes.
