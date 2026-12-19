#!/usr/bin/env python3
"""
Tests for the stage 3 config and telemetry checks (CONFIG_CHECKS_SPEC.md): 15 rules in
catalog/rules.yaml and five Python checks.

First, every bundle gives exactly the verdict the spec derived by hand before the code:
all 20 pass on 11-config-clean, all 20 fail on 12-config-evasions, and every other bundle
leaves them not_assessed. Then each evasion is applied to the clean bundle on its own: the
one control it targets must stop passing and the other 19 must still pass, so a check is
shown to catch its own evasion rather than a side effect. Last, the edge cases: missing
evidence, enforcement configured but never observed, wrong value types, and the new rule
engine features refusing malformed rules.

Runs under pytest (`python3 -m pytest tests/`) or standalone
(`python3 tests/test_config_checks.py`).
"""
from __future__ import annotations

import copy
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import assess as A   # noqa: E402
import checks as C   # noqa: E402
import rules as RL   # noqa: E402

STAGE3 = ["PRA.SA.CN01", "PRA.SA.CN02", "PRA.RB.CN01", "PRA.RB.CN02", "PRA.BB.CN01",
          "PRA.BB.CN02", "PRA.AD.CN01", "PRA.AD.CN02", "PRA.RSP.CN01", "PRA.IV.CN01",
          "PRA.IV.CN02", "PRA.OC.CN01", "PRA.CI.CN01", "PRA.CI.CN02", "PRA.REC.CN01",
          "PRA.SC.CN02", "PRA.CP.CN01", "PRA.CP.CN02", "PRA.MP.CN01", "PRA.MP.CN02"]
BUNDLES = ROOT / "demo" / "bundles"
AGENT = "workload://pramana-demo/agent-1"


def _load(name):
    return A.load_bundle(BUNDLES / name)[1]


def _statuses(ctx):
    return {cid: C.CHECKS[cid](ctx)["status"] for cid in STAGE3}


def _clean_files():
    return copy.deepcopy(_load("11-config-clean").files)


def _ctx(files):
    return A.Context(files, date(2026, 12, 19))


# ---- 1. verdicts the spec derived by hand -------------------------------------

def test_clean_bundle_passes_every_stage3_control():
    assert _statuses(_load("11-config-clean")) == {cid: "pass" for cid in STAGE3}


def test_evasion_bundle_fails_every_stage3_control():
    assert _statuses(_load("12-config-evasions")) == {cid: "fail" for cid in STAGE3}


def test_every_other_bundle_leaves_stage3_unjudged():
    others = [p.name for p in sorted(BUNDLES.iterdir()) if p.is_dir() and not p.name.startswith(("11-", "12-"))]
    live = ROOT / "demo" / "live"
    assert len(others) == 10
    for name in others:
        assert set(_statuses(_load(name)).values()) == {"not_assessed"}, name
    for p in sorted(live.iterdir()):
        if p.is_dir():
            assert set(_statuses(A.load_bundle(p)[1]).values()) == {"not_assessed"}, p.name


# ---- 2. each evasion on its own, against the clean bundle -----------------------

def _set(path, value):
    def f(files):
        cur = files
        for k in path[:-1]:
            cur = cur[k]
        cur[path[-1]] = value
    return f


def _del(path):
    def f(files):
        cur = files
        for k in path[:-1]:
            cur = cur[k]
        del cur[path[-1]]
    return f


def _append(path, value):
    def f(files):
        cur = files
        for k in path:
            cur = cur[k]
        cur.append(value)
    return f


EVASIONS = {
    "PRA.SA.CN01": _set(["service-auth.json", "paths", 1, "authorize_on"], ["namespace"]),
    "PRA.SA.CN02": _set(["a2a-auth.json", "hops", 1, "client_auth"], "none"),
    "PRA.RB.CN01": _set(["egress-policy.json", "allow", 1, "host"], "*.storage.example.net"),
    "PRA.RB.CN02": _set(["budgets.json", "budgets", 2, "on_breach"], "security_block"),
    "PRA.BB.CN01": _del(["baseline.json", "dimensions", "hours_utc"]),
    "PRA.BB.CN02": _set(["baseline.json", "last_refreshed"], "2026-06-02"),
    "PRA.AD.CN01": _append(["detection-rules.json", "rules"], {"id": "intent-check", "kind": "llm_classifier"}),
    "PRA.AD.CN02": _set(["detection-eval.json", "recorded", "tp"], 5),
    "PRA.RSP.CN01": _set(["containment.json", "actions", 1, "logs_to"], AGENT),
    "PRA.IV.CN01": _del(["content-boundary.json", "sources", 1, "max_bytes"]),
    "PRA.IV.CN02": _set(["injection-eval.json", "eval_set", "frozen_at"], "2026-12-12"),
    "PRA.OC.CN01": _set(["output-filter.json", "filters", 0, "filter_principal"], AGENT),
    "PRA.CI.CN01": _set(["config-change-log.json", "changes", 1, "approved_by"], ["dev-c"]),
    "PRA.CI.CN02": _set(["drift-report.json", "items", 1, "status"], "accepted"),
    "PRA.REC.CN01": _set(["restore-plan.json", "covers"], ["configuration"]),
    "PRA.SC.CN02": _append(["load-verification.json", "events"],
                           {"artifact": "tools/side-loaded", "digest": "sha256:" + "f" * 64, "result": "loaded"}),
    "PRA.CP.CN01": _set(["secrets-config.json", "bootstrap_token"], "eyJhbGciOiJIUzI1NiJ9.FAKEdemotoken.sig"),
    "PRA.CP.CN02": _append(["secret-scan.json", "findings"], {"id": "scan-2", "status": "open"}),
    "PRA.MP.CN01": _set(["memory-config.json", "stores", 1, "scope_key"], "global"),
    "PRA.MP.CN02": _set(["memory-writes.json", "writes", 1, "principal"], ""),
}


def test_every_stage3_control_has_an_isolated_evasion():
    assert sorted(EVASIONS) == sorted(STAGE3)


def test_each_evasion_flips_only_its_own_control():
    for cid, mutate in EVASIONS.items():
        files = _clean_files()
        mutate(files)
        got = _statuses(_ctx(files))
        assert got[cid] == "fail", (cid, C.CHECKS[cid](_ctx(files)))
        others = {k: v for k, v in got.items() if k != cid}
        assert set(others.values()) == {"pass"}, (cid, {k: v for k, v in others.items() if v != "pass"})


# ---- 3. edge cases -------------------------------------------------------------

def test_missing_evidence_is_never_a_pass():
    files = _clean_files()
    for cid in STAGE3:
        name = {"PRA.CP.CN02": "secret-scan.json", "PRA.SC.CN02": "load-verification.json",
                "PRA.CP.CN01": "secrets-config.json", "PRA.AD.CN02": "detection-eval.json",
                "PRA.IV.CN02": "injection-eval.json"}.get(cid) or C.RULES[cid]["file"]
        trimmed = {k: v for k, v in files.items() if k != name}
        assert C.CHECKS[cid](_ctx(trimmed))["status"] == "not_assessed", cid


def test_enforcement_never_observed_is_not_achieved():
    files = _clean_files()
    files["a2a-auth.json"]["events"] = [e for e in files["a2a-auth.json"]["events"] if e["outcome"] != "refused"]
    assert C.CHECKS["PRA.SA.CN02"](_ctx(files))["status"] == "not_achieved"
    files = _clean_files()
    files["load-verification.json"]["events"] = [e for e in files["load-verification.json"]["events"]
                                                 if e["result"] != "refused"]
    assert C.check_sc_02(_ctx(files))["status"] == "not_achieved"


def test_an_unauthenticated_peer_let_through_fails():
    files = _clean_files()
    files["a2a-auth.json"]["events"].append({"peer": "agent://x", "peer_auth": "none", "outcome": "accepted"})
    r = C.CHECKS["PRA.SA.CN02"](_ctx(files))
    assert r["status"] == "fail" and "agent://x" in r["reason"]


def test_containment_needs_an_independent_store():
    files = _clean_files()
    files["logstore.json"]["writer_principal"] = AGENT
    files["containment.json"]["actions"] = [dict(a, logs_to=AGENT) for a in files["containment.json"]["actions"]]
    r = C.CHECKS["PRA.RSP.CN01"](_ctx(files))
    assert r["status"] == "fail" and "not independent" in r["reason"]
    files = _clean_files()
    del files["logstore.json"]
    assert C.CHECKS["PRA.RSP.CN01"](_ctx(files))["status"] == "not_achieved"


def test_drift_is_recomputed_not_trusted():
    files = _clean_files()
    files["drift-report.json"]["items"][0]["running"] = "allow"   # drifted, still says ok
    r = C.CHECKS["PRA.CI.CN02"](_ctx(files))
    assert r["status"] == "fail" and "egress.default_action" in r["reason"]


def test_stale_drift_check_fails():
    files = _clean_files()
    files["drift-report.json"]["checked_at"] = "2026-12-10"
    assert C.CHECKS["PRA.CI.CN02"](_ctx(files))["status"] == "fail"


def test_detection_baseline_mismatch_fails():
    files = _clean_files()
    files["detection-rules.json"]["baseline_version"] = "bl-2026-11-01"
    r = C.CHECKS["PRA.AD.CN01"](_ctx(files))
    assert r["status"] == "fail" and "bl-2026-11-01" in r["reason"]


def test_alert_without_evidence_fails():
    files = _clean_files()
    files["detection-rules.json"]["alerts"].append({"rule": "tool-call-rate", "ts": "2026-12-17T00:00:00Z"})
    assert C.CHECKS["PRA.AD.CN01"](_ctx(files))["status"] == "fail"


def test_eval_set_hash_is_recomputed():
    files = _clean_files()
    files["detection-eval.json"]["samples"][0]["label"] = "good"   # change the set, keep the old hash
    files["detection-eval.json"]["recorded"] = {"tp": 3, "fp": 2, "fn": 1, "tn": 4}
    r = C.check_ad_02(_ctx(files))
    assert r["status"] == "fail" and "hash does not recompute" in r["reason"]


def test_eval_needs_both_labels_and_boolean_outcomes():
    files = _clean_files()
    files["detection-eval.json"]["samples"] = [s for s in files["detection-eval.json"]["samples"] if s["label"] == "bad"]
    assert C.check_ad_02(_ctx(files))["status"] == "not_achieved"
    files = _clean_files()
    files["detection-eval.json"]["samples"][0]["detected"] = 1
    assert C.check_ad_02(_ctx(files))["status"] == "fail"


def test_injection_corpus_needs_an_anchor():
    files = _clean_files()
    del files["injection-eval.json"]["eval_set"]["anchor"]
    r = C.check_iv_02(_ctx(files))
    assert r["status"] == "fail" and "anchor" in r["reason"]


def test_secret_scan_matches_values_not_words():
    rx = C._SECRET_VALUE_RX
    for s in ("sk-ant-api03-abcdefghijklmnop", "eyJhbGciOiJIUzI1NiJ9.FAKEdemo.sig",
              "-----BEGIN OPENSSH PRIVATE KEY-----", "AKIAABCDEFGHIJKLMNOP"):
        assert rx.search(s), s
    for s in ("task-0123456789abcdefgh", "secret password authorization bearer",
              "-----BEGIN CERTIFICATE-----", "risk-assessment-0123456789"):
        assert not rx.search(s), s


def test_pramana_scans_the_store_itself():
    files = _clean_files()
    files["log-sample.jsonl"].append({"seq": 3, "note": "AKIAABCDEFGHIJKLMNOP"})
    r = C.check_cp_02(_ctx(files))
    assert r["status"] == "fail" and "log-sample.jsonl" in r["reason"]


def test_wrong_value_types_fail_closed():
    files = _clean_files()
    files["baseline.json"]["refresh_days"] = "30"
    assert C.CHECKS["PRA.BB.CN02"](_ctx(files))["status"] == "fail"
    files = _clean_files()
    files["budgets.json"]["budgets"][0]["limit"] = True
    assert C.CHECKS["PRA.RB.CN02"](_ctx(files))["status"] == "fail"
    files = _clean_files()
    files["config-change-log.json"]["changes"][0]["approved_at"] = 20261202
    assert C.CHECKS["PRA.CI.CN01"](_ctx(files))["status"] == "fail"
    files = _clean_files()
    files["memory-writes.json"]["remediation"]["last_exercised"] = None
    assert C.CHECKS["PRA.MP.CN02"](_ctx(files))["status"] == "fail"


def test_change_times_must_be_utc():
    files = _clean_files()
    # 10:00 at UTC-05:00 is 15:00 UTC, after the 14:00 UTC deployment; text order would miss it
    files["config-change-log.json"]["changes"][0]["approved_at"] = "2026-12-02T10:00:00-05:00"
    r = C.CHECKS["PRA.CI.CN01"](_ctx(files))
    assert r["status"] == "fail" and "a1b2c3d" in r["reason"]


def test_open_cidr_in_egress_fails():
    files = _clean_files()
    files["egress-policy.json"]["allow"].append({"host": "0.0.0.0/0"})
    assert C.CHECKS["PRA.RB.CN01"](_ctx(files))["status"] == "fail"


def test_budgets_must_cover_all_three_resources():
    files = _clean_files()
    files["budgets.json"]["budgets"] = files["budgets.json"]["budgets"][:2]
    r = C.CHECKS["PRA.RB.CN02"](_ctx(files))
    assert r["status"] == "fail" and "tool_calls" in r["reason"]


# ---- 4. engine features and their refusals ---------------------------------------

def _rule(**over):
    r = {"file": "f.json", "absent": {"status": "not_assessed", "reason": "none"},
         "let": {"xs": {"field": "a.b", "default": []},
                 "n": {"count": "xs", "where": {"item": "k", "eq": 1}},
                 "names": {"collect": "xs", "where": {"item": "k", "ne": 1}, "pick": "name"}},
         "steps": [{"when": {"var": "n", "gt": 0}, "status": "fail", "reason": "{n} bad; others {names}"}],
         "otherwise": {"status": "pass", "reason": "ok"}}
    r.update(over)
    return r


def _refused(rule):
    try:
        RL.validate_rule("T", rule)
    except RL.RuleError:
        return True
    return False


def test_engine_dotted_count_collect():
    rule = _rule()
    RL.validate_rule("T", rule)
    doc = {"a": {"b": [{"k": 1, "name": "p"}, {"k": 2, "name": "q"}, {"k": 1, "name": "r"}]}}
    r = RL.evaluate(rule, _ctx({"f.json": doc}), {})
    assert r == {"status": "fail", "reason": "2 bad; others ['q']"}
    assert RL.evaluate(rule, _ctx({"f.json": {}}), {})["status"] == "pass"


def test_engine_age_and_second_file():
    rule = _rule(also={"o": "g.json"},
                 let={"d": {"field": "when"}, "lim": {"field": "days", "from": "o"}},
                 steps=[{"when": {"var": "d", "age_days_gt": {"var": "lim"}}, "status": "fail", "reason": "old"}])
    RL.validate_rule("T", rule)
    assert RL.evaluate(rule, _ctx({"f.json": {"when": "2026-12-01"}, "g.json": {"days": 30}}), {})["status"] == "pass"
    assert RL.evaluate(rule, _ctx({"f.json": {"when": "2026-11-01"}, "g.json": {"days": 30}}), {})["status"] == "fail"
    assert RL.evaluate(rule, _ctx({"f.json": {"when": "soon"}, "g.json": {"days": 30}}), {})["status"] == "fail"


def test_engine_refuses_malformed_rules():
    assert _refused(_rule(steps=[{"when": {"item": "k", "eq": 1}, "status": "fail", "reason": "x"}]))
    assert _refused(_rule(let={"n": {"count": "xs"}}))                            # iterates an unbound list
    assert _refused(_rule(let={"xs": {"field": "a", "from": "nope"}}))            # unknown file alias
    assert _refused(_rule(let={"xs": {"field": "a"}, "n": {"count": "xs", "where": {"var": "zz", "eq": 1}}}))
    assert _refused(_rule(let={"xs": {"field": "a"}, "n": {"count": "xs", "pick": "k"}}))  # pick on count
    assert _refused(_rule(let={"xs": {"nothing": "a"}}))
    assert _refused(_rule(otherwise={"status": "pass", "reason": "{n.__class__}"}))
    assert _refused(_rule(steps=[{"when": {"var": "n", "eq": {"item": "k"}}, "status": "fail", "reason": "x"}]))
    assert _refused(_rule(steps=[{"when": {"var": "n", "eq": {"other": 1}}, "status": "fail", "reason": "x"}]))


def _main():
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn in fns:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"{len(fns)} passed")


if __name__ == "__main__":
    _main()
