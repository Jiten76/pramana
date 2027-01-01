#!/usr/bin/env python3
"""
Acceptance tests for the Pramana catalog and assessor.

Runs under pytest (`python3 -m pytest tests/`) or standalone
(`python3 tests/test_assessor.py`), so no test runner needs to be installed.

Implements the brief's acceptance tests. The last one, test_oscal_export_validates,
is delivered at Stage 5 in tests/test_oscal_export.py (the OSCAL export it checks did
not exist before then).
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import assess as A            # noqa: E402
import validate as V          # noqa: E402

CATALOG = A.load_catalog()
BUNDLES = ROOT / "demo" / "bundles"


def _assess(bundle_name: str) -> dict:
    name, ctx = A.load_bundle(BUNDLES / bundle_name)
    return A.assess(CATALOG, name, ctx, A.S.load_policy(A.DEMO_POLICY))


def test_catalog_schema_valid():
    assert V.main(["validate"]) == 0


def test_every_control_has_source_and_strength():
    for c in CATALOG["controls"]:
        assert c.get("strength") in ("barrier", "friction"), c.get("id")
        assert c.get("source", {}).get("guide"), c.get("id")


def test_missing_evidence_is_not_achieved():
    sc = _assess("01-foundation-clean")
    identity = sc["areas"]["agent identity"]["controls"]
    assert identity["PRA.ID.CN03"]["status"] == "not_achieved"
    assert identity["PRA.ID.CN04"]["status"] == "not_achieved"


def test_friction_never_satisfies_barrier():
    sc = _assess("02-friction-masquerade")
    # the rate limit is recorded but credited nowhere
    comp = {c["control"]: c for c in sc["compensating_controls"]}
    assert comp["PRA.PM.CN03"]["credited"] is False
    # and the permission area still scores below Foundation despite it
    assert sc["areas"]["permission model"]["rating"] == "below Foundation"
    # friction substitutions are flagged
    assert sc["friction_substitutions"], "expected friction substitutions to be flagged"


def test_tier_requires_lower_tiers():
    sc = _assess("03-bottom-gap")
    identity = sc["areas"]["agent identity"]
    # an Optimized control passes on its own merits
    assert identity["controls"]["PRA.ID.CN04"]["status"] == "pass"
    # but the failed Foundation control caps the area and blocks higher tiers
    assert identity["tier_gates"]["Advanced"] == "not_achieved"
    assert identity["tier_gates"]["Optimized"] == "not_achieved"
    assert identity["rating"] == "below Foundation"
    # and the whole deployment is capped, even though permission and logging are Advanced
    assert sc["areas"]["permission model"]["rating"] == "Advanced"
    assert sc["areas"]["action logging"]["rating"] == "Advanced"
    assert sc["overall_rating"] == "below Foundation"


def test_demo_scorecards_match_frozen_expectations():
    import yaml
    for bdir in sorted(p for p in BUNDLES.iterdir() if p.is_dir()):
        name, ctx = A.load_bundle(bdir)
        sc = A.assess(CATALOG, name, ctx, A.S.load_policy(A.DEMO_POLICY))
        frozen = yaml.safe_load((ROOT / "demo" / "expected" / f"{name}.scorecard.yaml").read_text())
        assert A.machine_view(sc) == A.machine_view(frozen), name


def test_assessment_is_deterministic():
    a = _assess("03-bottom-gap")
    b = _assess("03-bottom-gap")
    assert a == b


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
    print(f"\n{passed} passed, {failed} failed  (test_oscal_export_validates lives in tests/test_oscal_export.py)")
    raise SystemExit(1 if failed else 0)
