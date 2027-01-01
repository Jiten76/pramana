#!/usr/bin/env python3
"""A control cannot pass on evidence its own deployment declares but the bundle lacks.

``deployment.yaml`` carries an evidence index: for each control, the files it was judged
from. Before this rule, a check whose file was deleted from the bundle could still come
back ``pass`` (or be skipped as "no evidence of this class"), so a bundle could be made to
look better by removing the evidence that contradicts it. Now a declared-but-missing
source fails the control closed, naming the missing file.
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import assess as A  # noqa: E402

CATALOG = A.load_catalog()
CLEAN = ROOT / "demo" / "bundles" / "01-foundation-clean"


def _control(card: dict, cid: str) -> dict:
    for area in card["areas"].values():
        if cid in area["controls"]:
            return area["controls"][cid]
    raise KeyError(cid)


def _assess(bundle: Path) -> dict:
    name, ctx = A.load_bundle(bundle)
    return A.assess(CATALOG, name, ctx, A.S.load_policy(A.DEMO_POLICY))


def test_removing_declared_evidence_fails_the_control_closed(tmp_path: Path) -> None:
    before = _control(_assess(CLEAN), "PRA.PM.CN01")
    assert before["status"] == "pass"

    bundle = tmp_path / "bundle"
    shutil.copytree(CLEAN, bundle)
    (bundle / "mcp-allowlist.json").unlink()  # declared in deployment.yaml for PRA.PM.CN01

    after = _control(_assess(bundle), "PRA.PM.CN01")
    assert after["status"] == "fail"
    assert after["reason"] == "collected and signed, but not handed in: mcp-allowlist.json"

    # Without a signed manifest the deployment's own index is what still names the file.
    name, ctx = A.load_bundle(bundle)
    unsigned = _control(A.assess(CATALOG, name, ctx, A.S.Policy(as_of="2026-11-23")), "PRA.PM.CN01")
    assert unsigned["status"] == "not_achieved"
    assert unsigned["reason"] == "declared evidence missing from the bundle: mcp-allowlist.json"


def test_a_complete_bundle_is_scored_exactly_as_before(tmp_path: Path) -> None:
    # The rule only engages on a missing file: a byte-identical copy scores identically.
    bundle = tmp_path / "bundle"
    shutil.copytree(CLEAN, bundle)
    assert _assess(bundle) == _assess(CLEAN)


if __name__ == "__main__":
    import tempfile

    for fn in (test_removing_declared_evidence_fails_the_control_closed,
               test_a_complete_bundle_is_scored_exactly_as_before):
        with tempfile.TemporaryDirectory() as d:
            fn(Path(d))
    print("ok")
