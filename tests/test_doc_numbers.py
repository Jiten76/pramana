#!/usr/bin/env python3
"""
The README's headline counts must equal their sealed sources — the build-time
number gate (tools/check_numbers.py), run as part of the suite so drift fails here,
not in front of an auditor who clicks through and watches the hero number change.

Runs under pytest (`python3 -m pytest tests/`) or standalone
(`python3 tests/test_doc_numbers.py`), so no test runner needs to be installed.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import check_numbers as CN  # noqa: E402


def test_readme_numbers_reconcile():
    """Every gated README number equals its sealed source (catalog counts, the
    machine-checked set, and the live test-function count)."""
    problems = CN.check()
    assert not problems, "README number drift:\n  " + "\n  ".join(problems)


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
