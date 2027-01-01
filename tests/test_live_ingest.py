#!/usr/bin/env python3
"""Acceptance tests for the real-evidence ingest path (Stage 2).

These assess the bundles under demo/live/ - REAL committed yukti/Sakshi evidence
ingested and independently chain-verified by tools/ingest.py - and confirm the
scorecard reproduces the hand-derived frozen expectation for each. The decisive
test is the last one: it tampers a single byte of the real ledger and asserts
LOG.CN02 flips pass -> fail, proving the pass is anchored to a re-verified hash
chain, not asserted.

Runs under pytest (`python3 -m pytest tests/`) or standalone
(`python3 tests/test_live_ingest.py`), so no runner needs to be installed.
"""
from __future__ import annotations

import copy
import json
import shutil
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import assess as A  # noqa: E402
import evidence_chain as EC  # noqa: E402
from evidence_chain import verify_chain  # noqa: E402

LIVE = ROOT / "demo" / "live"
CATALOG = A.load_catalog()
LIVE_BUNDLES = sorted(p for p in LIVE.iterdir() if p.is_dir())


def _assess(bundle_dir: Path) -> dict:
    name, ctx = A.load_bundle(bundle_dir)
    return A.assess(CATALOG, name, ctx, A.S.load_policy(A.DEMO_POLICY))


def test_live_bundles_staged():
    assert LIVE_BUNDLES, "no real bundles staged under demo/live/ (run tools/ingest.py)"


def test_live_bundles_match_frozen_expectations():
    for d in LIVE_BUNDLES:
        sc = _assess(d)
        frozen = yaml.safe_load((LIVE / f"{d.name}.expected.scorecard.yaml").read_text())
        assert A.machine_view(sc) == A.machine_view(frozen), d.name


def test_live_assessment_is_deterministic():
    for d in LIVE_BUNDLES:
        assert A.machine_view(_assess(d)) == A.machine_view(_assess(d)), d.name


def test_log02_pass_is_anchored_to_real_bytes():
    """The Sakshi live bundle's LOG.CN02 passes only because the real chain
    re-verifies. Tamper one payload byte in a copy and the pass must flip to
    fail - and LOG.CN03, whose reconciliation evidence rides the same chain,
    must reject too."""
    src = LIVE / "live-sakshi-notes"
    clean = _assess(src)["areas"]["action logging"]["controls"]
    assert clean["PRA.LOG.CN02"]["status"] == "pass"
    assert clean["PRA.LOG.CN03"]["status"] == "pass"

    with tempfile.TemporaryDirectory() as td:
        dst = Path(td) / "tampered"
        shutil.copytree(src, dst)
        led = dst / "ledger.jsonl"
        led.write_text(led.read_text(encoding="utf-8").replace('"status": "403"', '"status": "200"'),
                       encoding="utf-8")
        name, ctx = A.load_bundle(dst)
        tampered = A.assess(CATALOG, name, ctx, A.S.load_policy(A.DEMO_POLICY))["areas"]["action logging"]["controls"]
    assert tampered["PRA.LOG.CN02"]["status"] == "fail", tampered["PRA.LOG.CN02"]
    assert tampered["PRA.LOG.CN03"]["status"] == "fail", tampered["PRA.LOG.CN03"]


def _bundle_parts(d: Path):
    entries = [json.loads(l) for l in (d / "ledger.jsonl").read_text().splitlines() if l.strip()]
    anchor = None
    for fn in ("TIP_ANCHOR.json", "GIT_TAG_ANCHOR.json"):
        if (d / fn).exists():
            anchor = json.loads((d / fn).read_text())
    tip = (d / "published-tip.txt").read_text().strip() if (d / "published-tip.txt").exists() else None
    return entries, anchor, tip


def _flip_mid(s: str) -> str:
    i = len(s) // 2
    return s[:i] + ("A" if s[i] != "A" else "B") + s[i + 1:]


def test_live_anchors_verify_against_pinned_key():
    """Both live bundles carry a GENUINE out-of-band anchor - a signature by the
    pinned trust root over the recomputed tip - on its own surface/namespace."""
    e, a, t = _bundle_parts(LIVE / "live-sakshi-notes")
    v = verify_chain(e, anchor=a, inpack_tip=t)
    assert v.anchored and v.anchor.surface == "tip_anchor_json" and v.anchor.namespace == "yukti-evidence-tip", v.anchor
    e, a, t = _bundle_parts(LIVE / "live-yukti-clean-run")
    v = verify_chain(e, anchor=a, inpack_tip=t)
    assert v.anchored and v.anchor.surface == "git_tag" and v.anchor.namespace == "git", v.anchor


def test_anchor_fails_closed_on_ledger_tamper():
    """Re-stitching the ledger changes the recomputed tip, which the signature no
    longer covers -> anchor FAILED and the whole verification fails."""
    e, a, t = _bundle_parts(LIVE / "live-sakshi-notes")
    e2 = copy.deepcopy(e)
    e2[2]["record"].setdefault("payload", {})["_tamper"] = 1
    v = verify_chain(e2, anchor=a, inpack_tip=t)
    assert v.anchor.failed and not v.ok, v.anchor


def test_an_extra_key_beside_the_record_fails_verification():
    """A key added next to `record` is outside the entry hash, so it would ride along
    unverified. It is rejected, linkage stops, and the anchor no longer verifies."""
    e, a, t = _bundle_parts(LIVE / "live-sakshi-notes")
    e2 = copy.deepcopy(e)
    e2[2]["_tampered"] = True
    v = verify_chain(e2, anchor=a, inpack_tip=t)
    assert not v.ok
    assert any("L3" in p and "unexpected key" in p for p in v.problems), v.problems
    assert v.anchor.failed


def test_anchor_fails_on_forged_signature():
    e, a, t = _bundle_parts(LIVE / "live-sakshi-notes")
    bad = copy.deepcopy(a)
    bad["signature"] = _flip_mid(bad["signature"])
    v = verify_chain(e, anchor=bad, inpack_tip=t)
    assert v.anchor.failed and not v.ok, v.anchor


def test_anchor_fails_on_untrusted_signer():
    e, a, t = _bundle_parts(LIVE / "live-sakshi-notes")
    bad = copy.deepcopy(a)
    bad["identity"] = "attacker@evil.example"
    v = verify_chain(e, anchor=bad, inpack_tip=t)
    assert v.anchor.failed and not v.ok, v.anchor


def test_anchor_fails_closed_when_ssh_keygen_missing():
    """No verifier on the box must FAIL CLOSED with a DISTINCT 'ssh-keygen required'
    verdict - never a silent pass, and never mislabelled as a bad signature. The ledger
    bytes and the signature are untouched; only the verifier is unavailable."""
    def _absent() -> bool:
        return False
    e, a, t = _bundle_parts(LIVE / "live-sakshi-notes")
    orig = EC._ssh_keygen_available
    EC._ssh_keygen_available = _absent
    try:
        v = verify_chain(e, anchor=a, inpack_tip=t)
    finally:
        EC._ssh_keygen_available = orig
    assert v.anchor.failed and not v.ok, v.anchor
    detail = v.anchor.detail.lower()
    assert "ssh-keygen" in detail, v.anchor.detail
    # The verdict must be the DISTINCT missing-verifier one, not the plain
    # bad-signature / untrusted-signer verdict.
    assert "missing verifier" in detail, v.anchor.detail


def test_unanchored_when_no_signature():
    """A bare in-pack tip is NOT an anchor: no signature -> unanchored, honestly,
    while chain integrity still holds."""
    e, a, t = _bundle_parts(LIVE / "live-sakshi-notes")
    v = verify_chain(e, anchor=None, inpack_tip=t)
    assert v.anchor.state == "unanchored" and not v.anchored and v.ok, v.anchor


def test_log02_fails_when_only_the_anchor_is_forged():
    """Ledger bytes intact, but the signature is corrupted. The assessor must consult
    the anchor (not just the chain) and fail LOG.CN02 - proving the signature is load
    bearing, not decorative."""
    src = LIVE / "live-sakshi-notes"
    with tempfile.TemporaryDirectory() as td:
        dst = Path(td) / "forged"
        shutil.copytree(src, dst)
        ap = dst / "TIP_ANCHOR.json"
        a = json.loads(ap.read_text())
        a["signature"] = _flip_mid(a["signature"])
        ap.write_text(json.dumps(a, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        name, ctx = A.load_bundle(dst)
        controls = A.assess(CATALOG, name, ctx, A.S.load_policy(A.DEMO_POLICY))["areas"]["action logging"]["controls"]
    assert controls["PRA.LOG.CN02"]["status"] == "fail", controls["PRA.LOG.CN02"]


def test_log02_not_achieved_when_unanchored():
    """A real ledger with its out-of-band anchor removed is chain-intact but carries no
    attestation. PRA.LOG.CN02 is a barrier control ('any gap, reorder or edit is
    detectable'), so it must NOT pass: an unanchored pack can be fully re-stitched by its
    holder undetectably. It is not_achieved - not pass (no independent anchor) and not fail
    (the chain shows no defect). This is the missing-anchor fail-open the review caught;
    chain-integrity `ok` stays true (see test_unanchored_when_no_signature) - attestation
    is the separate axis that is absent."""
    src = LIVE / "live-sakshi-notes"
    with tempfile.TemporaryDirectory() as td:
        dst = Path(td) / "unanchored"
        shutil.copytree(src, dst)
        (dst / "TIP_ANCHOR.json").unlink()  # drop the only out-of-band anchor
        name, ctx = A.load_bundle(dst)
        controls = A.assess(CATALOG, name, ctx, A.S.load_policy(A.DEMO_POLICY))["areas"]["action logging"]["controls"]
    assert controls["PRA.LOG.CN02"]["status"] == "not_achieved", controls["PRA.LOG.CN02"]


if __name__ == "__main__":
    import traceback

    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed = failed = 0
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print(f"PASS {name}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL {name}: {e}")
        except Exception as e:  # noqa: BLE001
            failed += 1
            print(f"ERROR {name}: {e}")
            traceback.print_exc()
    print(f"\n{passed} passed, {failed} failed")
    raise SystemExit(1 if failed else 0)
