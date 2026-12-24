"""tools/catch.py: the one-command catch report over real live-run bundles.

It must show the catch only over evidence that verifies against the pinned trust root,
and exit non-zero, printing none of the story, when a ledger is edited or the anchor
is missing.
"""
from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "catch.py"
GAP = ROOT / "demo" / "live" / "live-sakshi-operator-gap"
DELEG = ROOT / "demo" / "live" / "live-sakshi-delegation"


sys.path.insert(0, str(ROOT / "tools"))

from catch import timing  # noqa: E402


def _recorded(bundle: Path) -> tuple:
    k = {}
    for line in (bundle / "ledger.jsonl").read_text().splitlines():
        p = json.loads(line)["record"]["payload"]
        k[p.get("kind")] = p
    return k["engine_decisions"]["decisions"], k["inputs"]["independent"]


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
    assert "timing: asked before each action, per the pack; 4 of 4 logged action(s)" in out
    assert any(line.split()[:2] == ["pass", "PRA.TR.CN01"] for line in out.splitlines())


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


def test_the_before_label_is_not_repeated_when_the_log_times_contradict_it():
    for bundle in (GAP, DELEG):
        decisions, logged = _recorded(bundle)
        assert timing(decisions, logged).startswith("asked before each action")
        hosts = {a["host"] for a in logged}
        for i, d in enumerate(decisions):
            if d["host"] not in hosts:
                continue  # no log entry to compare a hand-off or a deliverable with
            late = copy.deepcopy(decisions)
            late[i]["ts"] = max(a["ts"] for a in logged) + 1
            assert timing(late, logged).startswith("NOT SUPPORTED"), d
            assert timing(decisions[:i] + decisions[i + 1:], logged).startswith("NOT SUPPORTED"), d
            untimed = copy.deepcopy(decisions)
            del untimed[i]["ts"]
            assert timing(untimed, logged).startswith("NOT SUPPORTED"), d


def test_packs_that_do_not_claim_before_are_not_described_as_before():
    decisions, logged = _recorded(GAP)
    older = [{k: v for k, v in d.items() if k not in ("judged", "judged_at", "ts")} for d in decisions]
    assert timing(older, logged) == "the pack does not record when Yukti was asked"
    after = [{**d, "judged": "after_run"} for d in decisions]
    assert timing(after, logged) == "the pack records that Yukti was asked after the run"
    assert "mixed or unknown" in timing(after[:1] + decisions[1:], logged)
