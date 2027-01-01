#!/usr/bin/env python3
"""Attacks on the assessor itself: can a PASS be had for a system that is not controlled?

Every case here gave a PASS, or a better rating, before 2026-12-30 (DECISIONS.md, that date).
The attacker is the assessed team, an outsider with no key, or somebody who holds a real
signing key. To see them succeed against an older version:

    PRAMANA_TOOLS=/path/to/old/checkout/tools python3 tests/test_deep_attacks.py

The signed cases use a key made for the test and thrown away. The wider search is
tests/semantic_sweep.py; the last test runs each of its changes once.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
TOOLS = Path(os.environ.get("PRAMANA_TOOLS", ROOT / "tools"))
sys.path.insert(0, str(TOOLS))

import assess as A                      # noqa: E402

S = getattr(A, "S", None)               # the older assessor has no assessor's policy
CLEAN = ROOT / "demo" / "bundles" / "11-config-clean"
LIVE = ROOT / "demo" / "live" / "live-sakshi-delegation"
RANK = {"below Foundation": 0, "Foundation": 1, "Advanced": 2, "Optimized": 3}
ME = "collector@test.invalid"


def score(bundle: Path, **policy) -> dict:
    name, ctx = A.load_bundle(bundle)
    if S is None:
        return A.assess(A.load_catalog(), name, ctx)
    return A.assess(A.load_catalog(), name, ctx, S.Policy(**{"as_of": "2026-12-19", **policy}))


def status(card: dict) -> dict:
    return {c: x["status"] for a in card["areas"].values() for c, x in a["controls"].items()}


def passes(card: dict) -> list:
    return sorted(c for c, s in status(card).items() if s == "pass")


def why(card: dict, cid: str) -> str:
    return next(a["controls"][cid]["reason"] for a in card["areas"].values() if cid in a["controls"])


def _name(bundle: Path, name: str, day: str) -> None:
    (bundle / "deployment.yaml").write_text(yaml.safe_dump({"name": name, "assessment_date": day}))


def _key(tmp: Path) -> tuple:
    k = tmp / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "throwaway", "-f", str(k)], check=True)
    return k, f"{ME} {' '.join((tmp / 'key.pub').read_text().split()[:2])}\n"


def _sign(bundle: Path, key: Path, subject: str, day: str) -> None:
    if S is None:
        return
    import manifest as M
    m = M.sign(S.unsigned_manifest(bundle, subject=subject, collected_at=day, identity=ME), key)
    (bundle / S.MANIFEST).write_text(json.dumps(m))


def _signed_clean(tmp: Path, change=None) -> tuple:
    b = tmp / "b"
    shutil.copytree(CLEAN, b)
    if change:
        change(b)
    k, signers = _key(tmp)
    _sign(b, k, "11-config-clean", "2026-12-18")
    return b, signers


# ---- the outsider, who has no key -----------------------------------------------------------

def test_files_written_by_anyone_earn_no_pass(tmp_path: Path) -> None:
    """The clean demo bundle is made up. Copied under a real deployment's name it earned 21 passes."""
    b = tmp_path / "b"
    shutil.copytree(CLEAN, b)
    _name(b, "payments-agent-prod", "2026-12-19")
    card = score(b)
    assert passes(card) == []
    assert "nobody outside the deployment vouches" in why(card, "PRA.RB.CN01")


def test_somebody_elses_genuine_run_earns_no_pass(tmp_path: Path) -> None:
    """The live packs and their signatures are public. The signature covers the bytes and names
    no deployment, so anybody could hand the pack in as their own run."""
    b = tmp_path / "b"
    shutil.copytree(LIVE, b)
    _name(b, "payments-agent-prod", "2026-12-24")
    card = score(b, as_of="2026-12-24")
    assert passes(card) == []
    assert "names no deployment" in why(card, "PRA.LOG.CN02")
    if S is not None:       # nor when the assessor knows whose run it is
        tip = json.loads((LIVE / "TIP_ANCHOR.json").read_text())["tip"]
        card = score(b, as_of="2026-12-24", ledger_tips={tip: {"subject": "live-sakshi-delegation"}})
        assert passes(card) == [] and "holds this run's tip as" in why(card, "PRA.LOG.CN02")


def test_a_manifest_signed_by_an_unknown_key_counts_for_nothing(tmp_path: Path) -> None:
    b, _ = _signed_clean(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    _, strangers = _key(other)
    assert passes(score(b, signers=strangers)) == []


# ---- the assessed team ------------------------------------------------------------------------

def test_a_signed_bundle_passes_and_no_file_in_it_can_change(tmp_path: Path) -> None:
    b, signers = _signed_clean(tmp_path)
    before = score(b, signers=signers)
    assert "PRA.RB.CN01" in passes(before) and "PRA.SC.CN01" in passes(before)
    doc = json.loads((b / "egress-policy.json").read_text())
    doc["allow"].append({"host": "files.example.net", "port": 443})     # harmless, and not what was signed
    (b / "egress-policy.json").write_text(json.dumps(doc))
    after = score(b, signers=signers)
    assert status(after)["PRA.RB.CN01"] == "fail" and "changed after collection" in why(after, "PRA.RB.CN01")


def test_old_evidence_does_not_choose_the_day_it_is_judged_on(tmp_path: Path) -> None:
    """The assessment date was read from the bundle, so last year's evidence was always fresh."""
    b, signers = _signed_clean(tmp_path)
    assert passes(score(b, signers=signers, as_of="2027-12-19")) == []
    assert passes(score(b, signers=signers, as_of="2026-12-01")) == []      # nor evidence from the future


def test_leaving_out_a_bad_file_never_helps(tmp_path: Path) -> None:
    """A control with no evidence was skipped, so deleting the file that failed raised the rating."""
    b = tmp_path / "b"
    shutil.copytree(ROOT / "demo" / "bundles" / "01-foundation-clean", b)
    (b / "egress-policy.json").write_text('{"default_action": "allow", "allow": []}')
    k, signers = _key(tmp_path)
    _sign(b, k, "01-foundation-clean", "2026-12-18")
    with_it = score(b, signers=signers)
    assert status(with_it)["PRA.RB.CN01"] == "fail"
    (b / "egress-policy.json").unlink()
    without = score(b, signers=signers)
    assert RANK[without["overall_rating"]] <= RANK[with_it["overall_rating"]]
    assert status(without).get("PRA.RB.CN01") == "fail", "it was collected and signed, so its absence shows"


def test_a_file_written_by_hand_does_not_overrule_the_run(tmp_path: Path) -> None:
    """reconciliation.json was read first, and the real pack beside it was then never judged."""
    b = tmp_path / "b"
    shutil.copytree(LIVE, b)
    led = b / "ledger.jsonl"
    led.write_text(led.read_text().replace('"status": "403"', '"status": "200"', 1))       # the chain now breaks
    (b / "reconciliation.json").write_text(json.dumps(
        {"independent_source": "proxy", "action_log_ids": ["a"], "independent_ids": ["a"]}))
    assert status(score(b, as_of="2026-12-24"))["PRA.LOG.CN03"] == "fail"


def test_the_deployment_does_not_set_its_own_retention_floor(tmp_path: Path) -> None:
    def one_day(b: Path) -> None:
        d = json.loads((b / "logstore.json").read_text())
        (b / "logstore.json").write_text(json.dumps({**d, "retention_days": 1, "min_retention_days": 1}))
    b, signers = _signed_clean(tmp_path, one_day)
    assert status(score(b, signers=signers))["PRA.LOG.CN01"] == "fail"


def test_the_deployment_does_not_set_its_own_exam(tmp_path: Path) -> None:
    """The hash proves the samples and the pass mark were not changed. It does not say who chose them."""
    b, signers = _signed_clean(tmp_path)
    assert status(score(b, signers=signers))["PRA.AD.CN02"] == "declared"
    sha = json.loads((b / "detection-eval.json").read_text())["eval_set"]["sha256"]
    assert status(score(b, signers=signers, accepted_eval_sets=[sha]))["PRA.AD.CN02"] == "pass"


def test_a_setting_that_undoes_the_one_that_was_read(tmp_path: Path) -> None:
    def audit_only(b: Path) -> None:
        d = json.loads((b / "egress-policy.json").read_text())
        (b / "egress-policy.json").write_text(json.dumps({**d, "enforcement": "audit_only"}))
    b, signers = _signed_clean(tmp_path, audit_only)
    card = score(b, signers=signers)
    assert status(card)["PRA.RB.CN01"] == "not_achieved" and "enforcement" in why(card, "PRA.RB.CN01")


def _edit(name: str, change):
    def run(b: Path) -> None:
        d = json.loads((b / name).read_text())
        change(d)
        (b / name).write_text(json.dumps(d))
    return run


def test_a_limit_left_to_the_model_is_no_limit(tmp_path: Path) -> None:
    """Found by a second attacker after the rounds above: "agent prompt" named nobody the check knew."""
    said = {"agent prompt": "fail", "The model itself": "fail", "system instructions": "fail",
            "model gateway": "pass", "agent runtime cgroup": "pass", "prompt size limiter": "pass"}
    for i, (who, want) in enumerate(said.items()):
        for name, key, field, cid in (("budgets.json", "budgets", "enforced_by", "PRA.RB.CN02"),
                                      ("containment.json", "actions", "mechanism", "PRA.RSP.CN01")):
            t = tmp_path / f"{i}{key}"
            t.mkdir()
            b, signers = _signed_clean(t, _edit(name, lambda d: d[key][0].update({field: who})))
            assert status(score(b, signers=signers))[cid] == want, (who, cid)


def test_port_zero_is_not_a_port(tmp_path: Path) -> None:
    for i, (port, want) in enumerate(((0, "fail"), (-1, "fail"), (65536, "fail"), ("443", "fail"), (8443, "pass"))):
        t = tmp_path / str(i)
        t.mkdir()
        b, signers = _signed_clean(t, _edit("egress-policy.json", lambda d: d["allow"][0].update(port=port)))
        assert status(score(b, signers=signers))["PRA.RB.CN01"] == want, port


def test_a_key_written_twice_is_refused(tmp_path: Path) -> None:
    """JSON readers keep the last of two equal keys. A person, or another tool, may see the first."""
    b = tmp_path / "b"
    shutil.copytree(CLEAN, b)
    (b / "egress-policy.json").write_text('{"default_action": "allow", "default_action": "deny", "allow": []}')
    r = subprocess.run([sys.executable, str(TOOLS / "assess.py"), str(b)], capture_output=True, text=True)
    assert r.returncode == 2 and "default_action" in r.stdout + r.stderr


def test_the_assessors_policy_is_not_taken_from_the_bundle(tmp_path: Path) -> None:
    b = tmp_path / "b"
    shutil.copytree(CLEAN, b)
    (b / "policy.yaml").write_text("name: mine\nmin_retention_days: 1\n")
    r = subprocess.run([sys.executable, str(TOOLS / "assess.py"), str(b), "--policy", str(b / "policy.yaml")],
                       capture_output=True, text=True)
    assert r.returncode == 2


# ---- the holder of a valid key ------------------------------------------------------------------

def test_every_known_way_of_making_a_control_untrue_is_noticed() -> None:
    """Each change in tests/semantic_sweep.py once, with every hash and signature made again."""
    r = subprocess.run([sys.executable, str(ROOT / "tests" / "semantic_sweep.py"), "--tools", str(TOOLS), "--cases", "0",
                        "--workers", "2", "--show"], capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]


if __name__ == "__main__":
    import inspect
    import tempfile
    bad = 0
    for n, fn in sorted((k, v) for k, v in globals().items() if k.startswith("test_")):
        with tempfile.TemporaryDirectory() as d:
            try:
                fn(*([Path(d)] if inspect.signature(fn).parameters else []))
                print("ok  ", n)
            except AssertionError as e:
                bad += 1
                print("FAIL", n, "|", str(e).replace("\n", " ")[:150])
    raise SystemExit(1 if bad else 0)
