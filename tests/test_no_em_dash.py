#!/usr/bin/env python3
"""Gate: no em dash (U+2014) anywhere in the tracked tree, literal or JSON-escaped.

The house rule is zero em dashes in docs, code, tests and data. A short, named
exemption list covers artifacts whose bytes are fixed out of band - hashed into the
instruments lock or signed by an anchor or tag, so rewriting them would break
verification - plus vendored third-party schemas.

Runs under pytest or standalone (python3 tests/test_no_em_dash.py), like the other
tests, so no runner needs to be installed.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Needles built from code points, so this file holds neither a literal em dash nor
# the literal six-character escape and therefore never flags itself.
EMDASH = chr(0x2014)
ESCAPED = chr(0x5C) + "u2014"

# Exempt: bytes fixed by an out-of-band anchor, a signed tag, or the content-addressed
# lock (rewriting them breaks verification), plus vendored schemas. Keep this short.
EXEMPT_PATHS = {
    "demo/instruments.lock.yaml",          # content-addressed hashes, not prose
}
EXEMPT_SUFFIXES = (
    "/ledger.jsonl",                       # anchored evidence chains
    "/TIP_ANCHOR.json",                    # out-of-band tip signature
    "/GIT_TAG_ANCHOR.json",                # carried signed git tag
    "/published-tip.txt",                  # published chain tip
)
EXEMPT_PREFIXES = (
    "schema/",                             # vendored NIST OSCAL JSON Schemas
)

# When git is unavailable (a tarball download rather than a checkout), walk the tree
# instead and skip version-control, virtualenv and cache directories.
_SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".mypy_cache", ".ruff_cache", ".pytest_cache"}


def _tracked_files() -> list[str]:
    try:
        out = subprocess.run(
            ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout
        files = [line for line in out.splitlines() if line]
        if files:
            return files
    except (OSError, subprocess.CalledProcessError):
        pass
    # Outside a git checkout: walk the tree, skipping caches and virtualenvs.
    return [
        str(p.relative_to(ROOT))
        for p in ROOT.rglob("*")
        if p.is_file() and not _SKIP_DIRS.intersection(p.relative_to(ROOT).parts)
    ]


def _is_exempt(path: str) -> bool:
    return (
        path in EXEMPT_PATHS
        or path.endswith(EXEMPT_SUFFIXES)
        or path.startswith(EXEMPT_PREFIXES)
    )


def test_no_em_dash_in_tree():
    offenders = []
    for rel in _tracked_files():
        if _is_exempt(rel):
            continue
        try:
            text = (ROOT / rel).read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue  # binary or unreadable; em dashes live in text
        literal = text.count(EMDASH)
        escaped = text.count(ESCAPED)
        if literal or escaped:
            offenders.append(f"{rel}: {literal} literal, {escaped} escaped")
    assert not offenders, "em dash (U+2014) found in:\n  " + "\n  ".join(offenders)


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
