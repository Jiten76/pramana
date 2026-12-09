#!/usr/bin/env python3
"""
Number gate: the headline counts in README.md must equal the sealed sources, not
hand-typed drift. This is the build-time guard for the portfolio's own thesis —
"every number is re-checkable from the source" — applied to Pramana's own prose.

Sealed sources (never hand-typed here):
  - control / area / tier / barrier counts: computed from catalog/zta-controls.yaml
  - machine-checked count: controls whose id has an automated check in tools/checks.py
  - test count: `def test_*` functions across tests/*.py (equals the pytest collect
    count for this repo — all tests are plain top-level functions, no classes or
    parametrize)

Any README number that disagrees with its sealed source is a drift; the gate exits
non-zero and names every mismatch. Deterministic, stdlib + PyYAML only.

Usage:
    python3 tools/check_numbers.py        # exit 0 if every README number reconciles
"""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is required: pip install pyyaml. This tool installs nothing on its own.")

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
CATALOG = ROOT / "catalog" / "zta-controls.yaml"
TESTS = ROOT / "tests"

sys.path.insert(0, str(Path(__file__).resolve().parent))


def sealed() -> dict:
    """Compute every gated number from its sealed source."""
    catalog = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    controls = catalog["controls"]
    from checks import CHECKS  # imported late so a catalog-only run needs no checks import

    areas = {c["group"] for c in controls}
    barriers = [c for c in controls if c.get("strength") == "barrier"]
    friction = [c for c in controls if c.get("strength") == "friction"]
    machine_checked = [c for c in controls if c["id"] in CHECKS]

    test_fns = 0
    for p in sorted(TESTS.glob("test_*.py")):
        tree = ast.parse(p.read_text(encoding="utf-8"))
        test_fns += sum(
            1 for n in tree.body
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")
        )

    return {
        "controls": len(controls),
        "areas": len(areas),
        "barriers": len(barriers),
        "friction": len(friction),
        "machine_checked": len(machine_checked),
        "tests": test_fns,
    }


# Each check: a human label, a regex over README with one or more numeric groups,
# and the sealed key(s) those groups must equal (in order).
CHECKS_SPEC = [
    ("controls across capability areas",
     r"\*\*(\d+) controls across (\d+) capability areas\*\*", ("controls", "areas")),
    ("barriers vs total",
     r"(\d+) of the (\d+) controls are barriers", ("barriers", "controls")),
    ("machine-checks N of total (one minute)",
     r"machine-checks \*\*(\d+) of the (\d+)\*\*", ("machine_checked", "controls")),
    ("machine-checked N of total (honest limits)",
     r"\*\*(\d+) of \{?(\d+)\}? controls are machine-checked\*\*", ("machine_checked", "controls")),
    ("test suite count",
     r"full test suite \((\d+) tests;", ("tests",)),
]


def check() -> list[str]:
    text = README.read_text(encoding="utf-8")
    vals = sealed()
    problems: list[str] = []
    for label, pattern, keys in CHECKS_SPEC:
        m = re.search(pattern, text)
        if not m:
            problems.append(f"[{label}] pattern not found in README (reword? update the gate): {pattern}")
            continue
        for i, key in enumerate(keys):
            got = int(m.group(i + 1))
            want = vals[key]
            if got != want:
                problems.append(f"[{label}] README says {got} for '{key}', sealed source = {want}")
    return problems


def main(argv: list) -> int:
    problems = check()
    v = sealed()
    print("Pramana number gate (README prose vs sealed sources)")
    print(f"  sealed: controls={v['controls']} areas={v['areas']} barriers={v['barriers']} "
          f"friction={v['friction']} machine_checked={v['machine_checked']} tests={v['tests']}")
    if problems:
        for p in problems:
            print(f"  DRIFT: {p}")
        print("  RESULT: FAIL")
        return 1
    print("  RESULT: PASS (every gated README number reconciles)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
