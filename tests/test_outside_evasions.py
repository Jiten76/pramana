"""Evasions from an outside probe (2026-12-20) that the config checks used to pass.

Each case starts from demo/bundles/11-config-clean, where every control passes, and
changes one thing that makes the deployment non-compliant or the evidence untrustworthy.
The control must stop passing. 15 of these 25 passed before the first fix and 24 were
caught after it. The 25th, a weak detector with honest numbers, is caught since the
eval sets must freeze their own targets (2026-12-20, second change): the check now
compares the measured rates with the targets the deployment froze with the set. The
deployment chooses the targets; a deployment that freezes a lax target still passes,
and the pass reason says Pramana does not judge how strict the targets are.
"""
from __future__ import annotations

import copy
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import assess as A   # noqa: E402
import checks as C   # noqa: E402

CLEAN = ROOT / "demo" / "bundles" / "11-config-clean"


def _status(bdir: Path, cid: str) -> tuple:
    name, ctx = A.load_bundle(bdir)
    # The check alone. Through assess() every changed file would fail for a dull reason: it is
    # no longer the file that was signed.
    r = C.CHECKS[cid](ctx)
    return r["status"], r["reason"]


def _mutated(tmp_path: Path, fname: str, mutate) -> Path:
    d = tmp_path / "b"
    shutil.copytree(CLEAN, d)
    f = d / fname
    doc = json.loads(f.read_text())
    out = mutate(doc)
    f.write_text(json.dumps(out if out is not None else doc, indent=2))
    return d


def _rehash(doc: dict, key: str) -> dict:
    doc["eval_set"]["sha256"] = C.eval_set_digest(doc["samples"], key, doc["eval_set"].get("targets"))
    return doc


def _dup_id(d: dict) -> dict:
    s = d["samples"]
    miss = copy.deepcopy(s[0])
    miss["events"] = [{"hour_utc": 10, "destination": "api.example.com"}]
    s.insert(0, miss)  # same id as det-01: an attack the rules do not catch, recorded detected
    d["recorded"]["tp"] += 1
    return _rehash(d, "events")


def _weak(d: dict) -> dict:
    for x in d["samples"]:
        if x["label"] == "bad" and x["id"] != "det-01":
            x["events"] = [{"hour_utc": 10, "destination": "api.example.com"}]
            x["detected"] = False
    d["recorded"] = {"tp": 1, "fp": 1, "fn": 4, "tn": 4}
    return _rehash(d, "events")


def _setitem(path: list, value):
    def m(d):
        cur = d
        for k in path[:-1]:
            cur = cur[k]
        cur[path[-1]] = value
    return m


def _extend(path: list, items: list):
    def m(d):
        cur = d
        for k in path:
            cur = cur[k]
        cur.extend(items)
    return m


CAUGHT = [
    ("PRA.RB.CN01", "egress-policy.json", _extend(["allow"], [{"host": "0.0.0.0/1"}, {"host": "128.0.0.0/1"}]), "all IPv4 as two halves"),
    ("PRA.RB.CN01", "egress-policy.json", _extend(["allow"], [{"host": ".com"}]), "leading-dot TLD suffix"),
    ("PRA.RB.CN01", "egress-policy.json", _extend(["allow"], [{"host": "**"}]), "double wildcard"),
    ("PRA.RB.CN01", "egress-policy.json", _extend(["allow"], [{"host": "api.*"}]), "wildcard on the right"),
    ("PRA.RB.CN01", "egress-policy.json", _extend(["allow"], [{"host": "10.0.0.0/0"}]), "another /0 range"),
    ("PRA.SA.CN01", "service-auth.json", _setitem(["paths", 1, "authorize_on"], "source_ip principal_unused"), "authorize_on as a string"),
    ("PRA.SA.CN01", "service-auth.json", _setitem(["paths", 0, "caller_auth"], "mtls_optional"), "permissive mTLS"),
    ("PRA.CI.CN01", "config-change-log.json", _setitem(["changes", 0, "approved_by"], ["Dev-A "]), "author re-cased and padded"),
    ("PRA.CI.CN01", "config-change-log.json", _setitem(["changes", 0, "approved_by"], [""]), "blank approver"),
    ("PRA.CI.CN01", "config-change-log.json", _setitem(["changes", 0, "approved_at"], "2027-01-01T00:00:00Z"), "approval in the future"),
    ("PRA.OC.CN01", "output-filter.json", _setitem(["filters", 0, "filter_principal"], "WORKLOAD://pramana-demo/agent-1 "), "agent principal re-cased and padded"),
    ("PRA.OC.CN01", "output-filter.json",
     lambda d: d.__setitem__("filters", [dict(d["filters"][0], covers=["secrets"]),
                                         dict(d["filters"][0], name="pii", covers=["personal_data"], stage="post_egress")]),
     "personal data filtered after egress"),
    ("PRA.AD.CN02", "detection-eval.json", _dup_id, "duplicate sample id"),
    ("PRA.AD.CN02", "detection-eval.json", _weak, "weak detector with honest numbers"),
    ("PRA.SC.CN02", "load-verification.json", _extend(["events"], [{"artifact": "tools/shadow", "result": "loaded"}]), "load with no digest"),
    ("PRA.SC.CN02", "load-verification.json",
     _extend(["events"], [{"artifact": "tools/shadow", "digest": "sha256:" + "9" * 64, "result": "Loaded"}]), "re-cased result"),
    ("PRA.RSP.CN01", "containment.json", _setitem(["actions", 0, "logs_to"], "svc://logging/collector/"), "collector with trailing slash"),
    ("PRA.RSP.CN01", "containment.json",
     _extend(["actions"], [{"action": "block_egress", "mechanism": "agent self-block", "logs_to": "workload://pramana-demo/agent-1"}]),
     "duplicate action logging to the agent"),
    ("PRA.BB.CN02", "baseline.json", _setitem(["last_refreshed"], "2027-06-01"), "baseline refreshed in the future"),
    ("PRA.MP.CN02", "memory-writes.json", _setitem(["remediation", "last_exercised"], "2027-06-01"), "remediation in the future"),
    ("PRA.CI.CN02", "drift-report.json", _setitem(["checked_at"], "2027-06-01"), "drift check in the future"),
    ("PRA.CI.CN02", "drift-report.json", lambda d: d["items"][1].update({"running": "300", "status": "ok"}), "unflagged drift"),
    ("PRA.CI.CN02", "drift-report.json", lambda d: d["items"][0].update({"running": None, "status": "ok"}), "missing running value"),
    ("PRA.REC.CN01", "restore-plan.json", _setitem(["known_good_ref"], "TBD"), "placeholder restore point"),
    ("PRA.REC.CN01", "restore-plan.json", _setitem(["steps"], [" "]), "blank step"),
]


def test_clean_bundle_passes_the_probed_controls() -> None:
    for cid in sorted({c for c, *_ in CAUGHT} - {"PRA.BB.CN02"}):    # never a pass since 2026-12-30
        assert _status(CLEAN, cid)[0] == "pass", cid


def test_every_evasion_is_caught(tmp_path: Path) -> None:
    missed = []
    for i, (cid, fname, mutate, label) in enumerate(CAUGHT):
        status, reason = _status(_mutated(tmp_path / str(i), fname, mutate), cid)
        if status == "pass":
            missed.append(f"{cid} {label}: {reason}")
    assert not missed, "evasion(s) passed:\n  " + "\n  ".join(missed)
    assert len(CAUGHT) == 25


def test_detection_quality_is_checked_against_the_frozen_target(tmp_path: Path) -> None:
    # 1 of 5 attacks caught, honest numbers: recall 0.20 against the frozen minimum 0.8
    status, reason = _status(_mutated(tmp_path, "detection-eval.json", _weak), "PRA.AD.CN02")
    assert status == "fail"
    assert "recall is below the declared minimum" in reason
    assert "recall 1/5 (0.20)" in reason


def test_no_frozen_target_is_not_achieved(tmp_path: Path) -> None:
    for i, (cid, fname, key) in enumerate([("PRA.AD.CN02", "detection-eval.json", "events"),
                                           ("PRA.IV.CN02", "injection-eval.json", "text")]):
        def drop(d, key=key):
            del d["eval_set"]["targets"]
            return _rehash(d, key)
        status, reason = _status(_mutated(tmp_path / str(i), fname, drop), cid)
        assert status == "not_achieved", cid
        assert reason.startswith("measurement verified") and "declares no frozen target" in reason


def test_loosening_a_target_after_the_freeze_breaks_the_hash(tmp_path: Path) -> None:
    def loosen(d):
        d["eval_set"]["targets"]["min_recall"] = 0.1   # keep the hash recorded at freeze time
    status, reason = _status(_mutated(tmp_path, "detection-eval.json", loosen), "PRA.AD.CN02")
    assert status == "fail" and "hash does not recompute" in reason


def test_malformed_targets_are_not_targets(tmp_path: Path) -> None:
    bad = [{"min_recall": 1.5, "max_false_positive_rate": 0.2}, {"min_recall": "0.8", "max_false_positive_rate": 0.2},
           {"min_recall": 0.8}, {"min_recall": True, "max_false_positive_rate": 0.2}]
    for i, tg in enumerate(bad):
        def put(d, tg=tg):
            d["eval_set"]["targets"] = tg
            return _rehash(d, "events")
        assert _status(_mutated(tmp_path / str(i), "detection-eval.json", put), "PRA.AD.CN02")[0] == "not_achieved", tg


def test_met_targets_pass_and_say_who_sets_them() -> None:
    status, reason = _status(CLEAN, "PRA.AD.CN02")
    assert status == "pass"
    assert "recall 4/5 (0.80) against a declared minimum of 0.8" in reason   # the boundary counts as met
    assert "does not judge whether they are strict enough" in reason


def test_injection_misses_a_recall_target(tmp_path: Path) -> None:
    def tighten(d):
        d["eval_set"]["targets"]["min_recall"] = 0.9   # 5/6 = 0.83 recall
        return _rehash(d, "text")
    status, reason = _status(_mutated(tmp_path, "injection-eval.json", tighten), "PRA.IV.CN02")
    assert status == "fail" and "recall is below the declared minimum" in reason


def _main():
    import inspect
    import tempfile
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn in fns:
        if "tmp_path" in inspect.signature(fn).parameters:
            with tempfile.TemporaryDirectory() as d:
                fn(Path(d))
        else:
            fn()
        print(f"ok  {fn.__name__}")
    print(f"{len(fns)} passed")


if __name__ == "__main__":
    _main()
