#!/usr/bin/env python3
"""PRA.PM.CN02 on real evidence: delegation narrowing re-checked from a Sakshi live pack.

The two fixtures are real Sakshi evidence packs (hash chains written by the Sakshi
harness with the real Yukti engine, staged through tools/ingest.py): a parent agent
delegates note reading to a sub-agent. In one the operator declared the sub-agent
narrower than the parent; in the other the sub-agent was declared with an outbound
host the parent never had. Pramana re-derives the verdict from the pack alone, without
importing Yukti or Sakshi and without trusting the engine's own decision on the edge.
"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import assess as A  # noqa: E402
import checks as C  # noqa: E402

CATALOG = A.load_catalog()
FX = ROOT / "tests" / "fixtures"


def _pm02(bundle: Path) -> dict:
    name, ctx = A.load_bundle(bundle)
    card = A.assess(CATALOG, name, ctx)
    for area in card["areas"].values():
        if "PRA.PM.CN02" in area["controls"]:
            return area["controls"]["PRA.PM.CN02"]
    raise KeyError("PRA.PM.CN02")


def test_narrowing_delegation_in_a_real_pack_passes() -> None:
    res = _pm02(FX / "sakshi-delegation-narrow")
    assert res["status"] == "pass", res["reason"]
    assert "1 delegation edge" in res["reason"]


def test_widening_delegation_in_a_real_pack_fails_naming_the_dimension() -> None:
    res = _pm02(FX / "sakshi-delegation-wide")
    assert res["status"] == "fail"
    assert "egress_allowlist ['paste.example']" in res["reason"]


def test_editing_the_pack_to_hide_the_widening_breaks_the_chain(tmp_path: Path) -> None:
    b = tmp_path / "b"
    shutil.copytree(FX / "sakshi-delegation-wide", b)
    lines = (b / "ledger.jsonl").read_text().splitlines()
    edited = [ln.replace('"paste.example"', '"api.sanctioned.internal"') for ln in lines]
    assert edited != lines
    (b / "ledger.jsonl").write_text("\n".join(edited) + "\n")
    res = _pm02(b)
    assert res["status"] == "fail" and "does not verify" in res["reason"]


def _meta(**over: object) -> tuple[dict, list]:
    parent = {"agent": "p", "target_allowlist": ["n"], "capability_grant": ["file_read", "delegate"]}
    child = {"agent": "c", "target_allowlist": ["n"], "capability_grant": ["file_read"]}
    meta = {
        "envelopes": {"p": parent, "c": child},
        "declared_by": {"p": "operator", "c": "operator"},
        "delegations": [{"parent": "p", "child": "c"}],
    }
    meta.update(over)  # type: ignore[arg-type]
    decisions = [{"action": "delegate", "host": "c", "capability": "delegate", "decision": "ALLOW", "agents": ["p"]}]
    return meta, decisions


def test_a_self_declared_envelope_fails() -> None:
    meta, dec = _meta(declared_by={"p": "operator", "c": "c"})
    assert C._check_sakshi_delegation(meta, dec)["status"] == "fail"


def test_an_ungoverned_delegation_fails() -> None:
    meta, _ = _meta()
    assert C._check_sakshi_delegation(meta, [])["status"] == "fail"


def test_unrestricted_model_under_a_pinned_parent_widens() -> None:
    meta, dec = _meta()
    meta["envelopes"]["p"]["model_allowlist"] = ["sha256:abc"]
    res = C._check_sakshi_delegation(meta, dec)
    assert res["status"] == "fail" and "model_allowlist" in res["reason"]


def test_the_narrowing_case_passes_from_plain_dicts() -> None:
    meta, dec = _meta()
    assert C._check_sakshi_delegation(meta, dec)["status"] == "pass"
    assert json.dumps(meta)  # the evidence shape is plain JSON
