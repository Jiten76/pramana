#!/usr/bin/env python3
"""
Acceptance test for the OSCAL export.

This is the brief's `test_oscal_export_validates`, deferred from Stage 3 (when the
export did not exist) and delivered at Stage 5. It asserts the emitted OSCAL passes
every structural, cross-reference, reproducibility and official-NIST-schema check —
for the default bundle, and for every demo bundle, so the catalog→OSCAL and
scorecard→assessment-results mapping holds across pass / fail / not-achieved /
compensating / tampered cases alike.

Runs under pytest (`python3 -m pytest tests/`) or standalone
(`python3 tests/test_oscal_export.py`), so no test runner needs to be installed.
The official-schema gate needs `jsonschema`; absent it that gate SKIPs loudly inside
the validator and the structural checks still run.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import oscal_export as X    # noqa: E402
import oscal_validate as OV  # noqa: E402

BUNDLES = sorted(p.name for p in (ROOT / "demo" / "bundles").iterdir() if p.is_dir())


def _failures(bundle: str):
    return [(cid, msg) for cid, ok, msg in OV.collect(bundle) if not ok]


def test_oscal_export_validates():
    """The default bundle's OSCAL conforms on every check, including conformance to
    NIST's published OSCAL 1.1.2 JSON Schema."""
    fails = _failures(X.DEFAULT_BUNDLE)
    assert not fails, f"{X.DEFAULT_BUNDLE}: {fails}"


def test_oscal_export_all_bundles_conform():
    """Every demo bundle maps to conformant OSCAL — pass, fail, not-achieved,
    compensating and tampered-ledger cases alike."""
    for b in BUNDLES:
        fails = _failures(b)
        assert not fails, f"{b}: {fails}"
    # restore the canonical default artifact on disk (collect() writes per bundle)
    X.write_all(X.DEFAULT_BUNDLE)


def test_oscal_is_byte_reproducible():
    """A fresh build equals the committed on-disk artifact (deterministic uuid5 +
    fixed build clock); only the assessment run's own clock is data-driven."""
    X.write_all(X.DEFAULT_BUNDLE)
    docs = X.build_all(X.DEFAULT_BUNDLE)
    for fname, doc in docs.items():
        on_disk = (X.OUT / fname).read_text(encoding="utf-8")
        assert on_disk == X._dumps(doc), fname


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
