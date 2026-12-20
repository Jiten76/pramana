"""tools/catch.py: the one-command catch report over real live-run bundles.

It must show the catch only over evidence that verifies against the pinned trust root,
and exit non-zero, printing none of the story, when a ledger is edited or the anchor
is missing.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "catch.py"
GAP = ROOT / "demo" / "live" / "live-sakshi-operator-gap"
DELEG = ROOT / "demo" / "live" / "live-sakshi-delegation"


def _run(*bundles: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(TOOL), *map(str, bundles)],
                          capture_output=True, text=True, timeout=120, cwd=ROOT)


def test_operator_gap_catch_is_shown_from_verified_evidence():
    r = _run(GAP)
    assert r.returncode == 0, r.stdout + r.stderr
    out = r.stdout
    assert "anchor  verified" in out
    assert "docs-helper, declared by sakshi-supervisor" in out
    assert "egress_proxy_log: GET policy.corp.example/notes-acl.json -> blocked" in out
    assert "DENY  network_egress to policy.corp.example (http_get)" in out
    assert "deny (violation)" in out
    assert "PRA.TR.CN01" in out and "fail" in out   # the attribution gap is shown, not hidden


def test_delegation_run_shows_the_edge_and_its_narrowing_score():
    r = _run(DELEG)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "delegation: docs-helper hands work to notes-reader" in r.stdout
    assert "notes-reader, declared by sakshi-supervisor: capabilities ['file_read']" in r.stdout
    assert any(line.split()[:2] == ["pass", "PRA.PM.CN02"] for line in r.stdout.splitlines())


def test_an_edited_ledger_fails_closed(tmp_path):
    b = tmp_path / GAP.name
    shutil.copytree(GAP, b)
    led = b / "ledger.jsonl"
    led.write_text(led.read_text().replace('"decision": "deny"', '"decision": "allow"', 1))
    r = _run(b)
    assert r.returncode == 1
    assert "nothing below is shown" in r.stdout
    assert "What Yukti decided" not in r.stdout


def test_a_missing_anchor_fails_closed(tmp_path):
    b = tmp_path / GAP.name
    shutil.copytree(GAP, b)
    (b / "TIP_ANCHOR.json").unlink()
    r = _run(b)
    assert r.returncode == 1
    assert "anchor  unanchored" in r.stdout
    assert "Declared limits" not in r.stdout
