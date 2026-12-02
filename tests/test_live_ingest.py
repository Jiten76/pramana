#!/usr/bin/env python3
"""Acceptance tests for the real-evidence ingest path (Stage 2).

These assess the bundles under demo/live/ — REAL committed yukti/Sakshi evidence
ingested and independently chain-verified by tools/ingest.py — and confirm the
scorecard reproduces the hand-derived frozen expectation for each. The decisive
test is the last one: it tampers a single byte of the real ledger and asserts
LOG.CN02 flips pass -> fail, proving the pass is anchored to a re-verified hash
chain, not asserted.

Runs under pytest (`python3 -m pytest tests/`) or standalone
(`python3 tests/test_live_ingest.py`), so no runner needs to be installed.
"""
from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import assess as A  # noqa: E402

LIVE = ROOT / "demo" / "live"
CATALOG = A.load_catalog()
LIVE_BUNDLES = sorted(p for p in LIVE.iterdir() if p.is_dir())


def _assess(bundle_dir: Path) -> dict:
    name, ctx = A.load_bundle(bundle_dir)
    return A.assess(CATALOG, name, ctx)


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
    fail — and LOG.CN03, whose reconciliation evidence rides the same chain,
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
        tampered = A.assess(CATALOG, name, ctx)["areas"]["action logging"]["controls"]
    assert tampered["PRA.LOG.CN02"]["status"] == "fail", tampered["PRA.LOG.CN02"]
    assert tampered["PRA.LOG.CN03"]["status"] == "fail", tampered["PRA.LOG.CN03"]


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
