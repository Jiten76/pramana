"""Evasions from an outside probe (2026-12-20) that the config checks used to pass.

Each case starts from demo/bundles/11-config-clean, where every control passes, and
changes one thing that makes the deployment non-compliant or the evidence untrustworthy.
The control must stop passing. 15 of these 25 passed before this fix; 24 are now caught.
The last one is a stated limit, pinned below: the detection-quality checks verify that
the recorded numbers are honest, not that the detector is good enough.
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
CAT = A.load_catalog()


def _status(bdir: Path, cid: str) -> tuple:
    name, ctx = A.load_bundle(bdir)
    sc = A.assess(CAT, name, ctx)
    for area in sc["areas"].values():
        if cid in area["controls"]:
            c = area["controls"][cid]
            return c["status"], c["reason"]
    raise KeyError(cid)


def _mutated(tmp_path: Path, fname: str, mutate) -> Path:
    d = tmp_path / "b"
    shutil.copytree(CLEAN, d)
    f = d / fname
    doc = json.loads(f.read_text())
    out = mutate(doc)
    f.write_text(json.dumps(out if out is not None else doc, indent=2))
    return d


def _rehash(doc: dict, key: str) -> dict:
    doc["eval_set"]["sha256"] = C.eval_set_digest(doc["samples"], key)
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
    for cid in sorted({c for c, *_ in CAUGHT}):
        assert _status(CLEAN, cid)[0] == "pass", cid


def test_every_evasion_is_caught(tmp_path: Path) -> None:
    missed = []
    for i, (cid, fname, mutate, label) in enumerate(CAUGHT):
        status, reason = _status(_mutated(tmp_path / str(i), fname, mutate), cid)
        if status == "pass":
            missed.append(f"{cid} {label}: {reason}")
    assert not missed, "evasion(s) passed:\n  " + "\n  ".join(missed)
    assert len(CAUGHT) == 24


def test_detection_quality_is_not_judged_and_says_so(tmp_path: Path) -> None:
    # A detector that catches 1 of 5 attacks, with honest numbers, still passes: the
    # check verifies the measurement, and its reason says it does not judge quality.
    status, reason = _status(_mutated(tmp_path, "detection-eval.json", _weak), "PRA.AD.CN02")
    assert status == "pass"
    assert reason.startswith("measurement verified")
    assert "does not judge whether they are good enough" in reason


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
