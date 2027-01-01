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

# Two of the twenty never pass since 2026-12-30: their files describe the property and carry
# nothing it could be checked from.
CLEAN = {cid: "not_achieved" if cid in ("PRA.BB.CN02", "PRA.IV.CN01") else "pass" for cid in STAGE3}


def test_clean_bundle_passes_every_control_that_can_be_shown():
    assert _statuses(_load("11-config-clean")) == CLEAN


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


def _targets(fname, key, targets):
    """Set (or, with None, remove) an eval set's frozen targets and re-freeze its hash,
    so only the target check can change the verdict."""
    def f(files):
        es = files[fname]["eval_set"]
        if targets is None:
            es.pop("targets", None)
        else:
            es["targets"] = targets
        es["sha256"] = C.eval_set_digest(files[fname]["samples"], key, es.get("targets"))
    return f


EVASIONS = {
    "PRA.SA.CN01": _set(["service-auth.json", "paths", 1, "authorize_on"], ["namespace"]),
    "PRA.SA.CN02": _set(["a2a-auth.json", "hops", 1, "client_auth"], "none"),
    "PRA.RB.CN01": _set(["egress-policy.json", "allow", 1, "host"], "*.storage.example.net"),
    "PRA.RB.CN02": _set(["budgets.json", "budgets", 2, "on_breach"], "security_block"),
    "PRA.BB.CN01": _del(["baseline.json", "dimensions", "hours_utc"]),
    "PRA.BB.CN02": _set(["baseline.json", "last_refreshed"], "2026-06-02"),
    "PRA.AD.CN01": _set(["detection-rules.json", "baseline_version"], "bl-2026-11-01"),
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
        assert others == {k: v for k, v in CLEAN.items() if k != cid}, cid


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
    r = C.check_ad_02(_ctx(files))
    assert r["status"] == "fail" and "hash does not recompute" in r["reason"]


def test_eval_needs_both_labels_and_boolean_outcomes():
    files = _clean_files()
    files["detection-eval.json"]["samples"] = [s for s in files["detection-eval.json"]["samples"] if s["label"] == "bad"]
    assert C.check_ad_02(_ctx(files))["status"] == "not_achieved"
    files = _clean_files()
    files["detection-eval.json"]["samples"][0]["detected"] = 1
    assert C.check_ad_02(_ctx(files))["status"] == "fail"


def test_detection_is_replayed_not_trusted():
    files = _clean_files()
    ev = files["detection-eval.json"]
    ev["samples"][4]["detected"] = True            # det-05: the rules do not fire on it
    ev["recorded"] = {"tp": 5, "fp": 1, "fn": 0, "tn": 4}
    r = C.check_ad_02(_ctx(files))
    assert r["status"] == "fail" and "det-05" in r["reason"] and "re-ran" in r["reason"]


def test_detection_events_edited_after_freeze_break_the_hash():
    files = _clean_files()
    files["detection-eval.json"]["samples"][0]["events"][0]["destination"] = "api.example.com"
    r = C.check_ad_02(_ctx(files))
    assert r["status"] == "fail" and "hash does not recompute" in r["reason"]


def test_an_llm_rule_fails_alerting_and_cannot_confirm_quality():
    files = _clean_files()
    files["detection-rules.json"]["rules"].append({"id": "intent-check", "kind": "llm_classifier"})
    assert C.CHECKS["PRA.AD.CN01"](_ctx(files))["status"] == "fail"
    r = C.check_ad_02(_ctx(files))
    assert r["status"] == "not_achieved" and "intent-check" in r["reason"]


def test_a_rule_without_parameters_cannot_be_replayed():
    files = _clean_files()
    files["detection-rules.json"]["rules"][0].pop("values")
    assert C.check_ad_02(_ctx(files))["status"] == "not_achieved"
    files = _clean_files()
    del files["detection-rules.json"]
    assert C.check_ad_02(_ctx(files))["status"] == "not_achieved"


def test_every_deterministic_rule_kind_runs():
    ev = [{"destination": "a", "hour_utc": 9, "step": "read"}, {"destination": "b", "hour_utc": 22, "step": "send"}]
    assert C._rule_hits({"kind": "allowlist", "field": "destination", "values": ["a"]}, ev)
    assert not C._rule_hits({"kind": "allowlist", "field": "destination", "values": ["a", "b"]}, ev)
    assert C._rule_hits({"kind": "denylist", "field": "destination", "values": ["b"]}, ev)
    assert C._rule_hits({"kind": "match", "field": "step", "equals": "send"}, ev)
    assert C._rule_hits({"kind": "threshold", "field": "hour_utc", "max": 20}, ev)
    assert not C._rule_hits({"kind": "threshold", "field": "hour_utc", "min": 8, "max": 23}, ev)
    assert C._rule_hits({"kind": "rate", "max_events": 1}, ev)
    assert C._rule_hits({"kind": "sequence", "steps": [{"step": "read"}, {"step": "send"}]}, ev)
    assert not C._rule_hits({"kind": "sequence", "steps": [{"step": "send"}, {"step": "read"}]}, ev)
    assert set(C.DETERMINISTIC_RULE_KINDS) == {"allowlist", "denylist", "match", "threshold", "rate", "sequence"}


def test_injection_check_is_replayed_not_trusted():
    files = _clean_files()
    ev = files["injection-eval.json"]
    ev["samples"][5]["detected"] = True            # obfuscated text no pattern matches
    ev["recorded"] = {"tp": 6, "fp": 0, "fn": 0, "tn": 6}
    r = C.check_iv_02(_ctx(files))
    assert r["status"] == "fail" and "inj-06" in r["reason"]
    files = _clean_files()
    del files["injection-eval.json"]["check"]
    assert C.check_iv_02(_ctx(files))["status"] == "not_achieved"


def test_redaction_must_precede_storage_and_hashing():
    files = _clean_files()
    files["secret-scan.json"]["redaction"] = {"applied_before": ["hashing"]}
    r = C.check_cp_02(_ctx(files))
    assert r["status"] == "fail" and "storage" in r["reason"]


def test_approvers_must_be_a_list():
    files = _clean_files()
    files["config-change-log.json"]["changes"][0]["approved_by"] = "reviewer-b"
    r = C.CHECKS["PRA.CI.CN01"](_ctx(files))
    assert r["status"] == "fail" and "a1b2c3d" in r["reason"]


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


# ---- 3b. every step of every check, pinned by status and reason --------------------
# One case per rule step and per Python guard. Each case changes the clean bundle so
# exactly that step decides, and asserts its status and a phrase only that step uses.
# Removing or reordering any step makes a case fail (the mutation sweep relies on this).

def _drop_file(name):
    def f(files):
        del files[name]
    return f


def _old(n_days):
    from datetime import timedelta
    return (date(2026, 12, 19) - timedelta(days=n_days)).isoformat()


AG = AGENT
STEP_CASES = [
    ("PRA.SA.CN01", _set(["service-auth.json", "paths"], []), "not_achieved", "no service-to-service path"),
    ("PRA.SA.CN01", _set(["service-auth.json", "paths", 0, "caller_auth"], "ip_allowlist"), "fail", "without a verifiable caller credential"),
    ("PRA.SA.CN01", _set(["service-auth.json", "paths", 0, "authorize_on"], ["source_ip"]), "fail", "network position"),
    ("PRA.SA.CN02", _set(["a2a-auth.json", "hops"], []), "not_achieved", "no agent-to-agent hop"),
    ("PRA.SA.CN02", _set(["a2a-auth.json", "hops", 0, "server_auth"], "none"), "fail", "one end does not authenticate"),
    ("PRA.SA.CN02", _append(["a2a-auth.json", "events"], {"peer": "agent://y", "peer_auth": "none", "outcome": "accepted"}), "fail", "not refused"),
    ("PRA.SA.CN02", _set(["a2a-auth.json", "events"], []), "not_achieved", "no refusal"),
    ("PRA.RB.CN01", _set(["egress-policy.json", "default_action"], "allow"), "fail", "not deny"),
    ("PRA.RB.CN01", _set(["egress-policy.json", "allow", 0, "host"], ""), "fail", "open, wildcard or blank"),
    ("PRA.RB.CN01", _set(["egress-policy.json", "allow"], [{"host": "0.0.0.0/1"}, {"host": "128.0.0.0/1"}]), "fail", "open, wildcard or blank"),
    ("PRA.RB.CN02", _del(["budgets.json", "budgets", 2]), "fail", "must cover compute, tokens and tool_calls"),
    ("PRA.RB.CN02", _set(["budgets.json", "budgets", 0, "limit"], 0), "fail", "no positive limit"),
    ("PRA.RB.CN02", _set(["budgets.json", "budgets", 0, "enforced_by"], ""), "fail", "no named enforcement point"),
    ("PRA.RB.CN02", _set(["budgets.json", "budgets", 1, "on_breach"], "log_only"), "fail", "other than a capacity event"),
    ("PRA.BB.CN01", _set(["baseline.json", "version"], ""), "fail", "no version"),
    ("PRA.BB.CN01", _set(["baseline.json", "dimensions", "tools"], []), "fail", "tools dimension"),
    ("PRA.BB.CN01", _set(["baseline.json", "dimensions", "destinations"], []), "fail", "destinations dimension"),
    ("PRA.BB.CN01", _set(["baseline.json", "dimensions", "volume_per_hour"], "high"), "fail", "volume dimension"),
    ("PRA.BB.CN01", _del(["baseline.json", "dimensions", "hours_utc"]), "fail", "hours dimension"),
    ("PRA.BB.CN02", _del(["baseline.json", "derived_from"]), "not_achieved", "no derivation"),
    ("PRA.BB.CN02", _set(["baseline.json", "derived_from", "telemetry_window_days"], 0), "fail", "telemetry window"),
    ("PRA.BB.CN02", _set(["baseline.json", "derived_from", "events"], 0), "fail", "observed no events"),
    ("PRA.BB.CN02", _set(["baseline.json", "derived_from", "source"], ""), "fail", "no telemetry source"),
    ("PRA.BB.CN02", _set(["baseline.json", "refresh_days"], 0), "fail", "refresh schedule"),
    ("PRA.BB.CN02", _set(["baseline.json", "last_refreshed"], "recently"), "fail", "last_refreshed is not a date"),
    ("PRA.BB.CN02", _set(["baseline.json", "last_refreshed"], _old(31)), "fail", "older than its 30-day schedule"),
    ("PRA.AD.CN01", _set(["detection-rules.json", "rules"], []), "not_achieved", "no detection rules declared"),
    ("PRA.AD.CN01", _set(["detection-rules.json", "rules", 1, "kind"], "embedding_similarity"), "fail", "not deterministic"),
    ("PRA.AD.CN01", _drop_file("baseline.json"), "fail", "no baseline to check it against"),
    ("PRA.AD.CN01", _set(["detection-rules.json", "baseline_version"], "bl-x"), "fail", "but the baseline is version"),
    ("PRA.AD.CN01", _set(["detection-rules.json", "alerts", 0, "evidence"], []), "fail", "no triggering evidence"),
    ("PRA.AD.CN01", _set(["detection-rules.json", "alerts", 0, "rule"], "ghost-rule"), "fail", "no known rule"),
    ("PRA.RSP.CN01", _del(["containment.json", "actions", 2]), "fail", "must cover revoke_credential"),
    ("PRA.RSP.CN01", _set(["containment.json", "actions", 0, "mechanism"], ""), "fail", "with no mechanism"),
    ("PRA.RSP.CN01", _drop_file("logstore.json"), "not_achieved", "no independent log store"),
    ("PRA.RSP.CN01", _set(["logstore.json", "writer_principal"], AG), "fail", "not independent"),
    ("PRA.RSP.CN01", _set(["containment.json", "actions", 2, "logs_to"], "svc://other"), "fail", "do not log to the independent store"),
    ("PRA.IV.CN01", lambda f: None, "not_achieved", "nothing here shows that instructions"),
    ("PRA.BB.CN02", lambda f: None, "not_achieved", "the events are not here"),
    ("PRA.BB.CN01", _set(["baseline.json", "dimensions", "tools"], ["*"]), "fail", "not a list of named tools"),
    ("PRA.BB.CN01", _set(["baseline.json", "dimensions", "destinations"], "any"), "fail", "not a list of named destinations"),
    ("PRA.AD.CN01", _set(["detection-rules.json", "rules", 0], {"id": "r0", "kind": "allowlist", "field": "destination"}), "fail", "can never fire"),
    ("PRA.CI.CN02", _set(["drift-report.json", "items"], []), "not_achieved", "compares no setting"),
    ("PRA.CI.CN02", _set(["drift-report.json", "items", 0], {"key": "k", "status": "ok"}), "fail", "without a name, an expected value"),
    ("PRA.CI.CN02", _set(["drift-report.json", "schedule_days"], 3650), "fail", "no schedule from 1 to"),
    ("PRA.MP.CN02", _set(["memory-writes.json", "remediation", "schedule_days"], 3650), "fail", "no exercise schedule from 1 to"),
    ("PRA.MP.CN02", _set(["memory-writes.json", "writes", 0, "ts"], "yesterday"), "fail", "no principal or no time"),
    ("PRA.SC.CN02", _set(["load-verification.json", "events"], [{"artifact": "x", "digest": "sha256:" + "e" * 64, "result": "refused"}]), "not_achieved", "no artifact was loaded"),
    ("PRA.SC.CN02", _set(["load-verification.json", "events", 1, "digest"], "sha256:" + "1" * 64), "fail", "does not pin for them"),
    ("PRA.CP.CN01", _set(["secrets-config.json", "store"], "none"), "fail", "no managed secret store"),
    ("PRA.CP.CN02", _set(["log-sample.jsonl"], []), "not_achieved", "empty store file"),
    ("PRA.CP.CN02", _set(["secret-scan.json", "findings"], "none"), "fail", "does not list its findings"),
    ("PRA.BB.CN01", _set(["baseline.json", "dimensions", "hours_utc"], [30, 40]), "fail", "not a list of hours"),
    ("PRA.SA.CN02", _set(["a2a-auth.json", "events", 0, "ts"], "2019-01-01T00:00:00Z"), "not_achieved", "days before the assessment"),
    ("PRA.CI.CN01", _set(["config-change-log.json", "changes", 0, "author"], "unknown"), "fail", "no named author"),
    ("PRA.MP.CN02", _set(["memory-writes.json", "writes", 0, "principal"], "anonymous"), "fail", "no principal or no time"),
    ("PRA.MP.CN02", _set(["memory-writes.json", "writes", 0, "ts"], "2031-01-01T00:00:00Z"), "fail", "after the assessment"),
    ("PRA.AD.CN02", _set(["detection-eval.json", "run_at"], "2031-01-01"), "fail", "after the assessment"),
    ("PRA.AD.CN02", _set(["detection-eval.json", "run_at"], "2020-01-01"), "not_achieved", "days old"),
    ("PRA.CP.CN02", _append(["log-sample.jsonl"], {"seq": 3, "password": "hunter2hunter2"}), "fail", "a value under password"),
    ("PRA.IV.CN02", _set(["injection-eval.json", "eval_set", "anchor"], "none"), "fail", "no external anchor"),
    ("PRA.SC.CN02", _set(["load-verification.json", "verifier"], "TBD"), "fail", "no load-time verifier"),
    ("PRA.RB.CN02", _set(["budgets.json", "budgets", 0, "enforced_by"], AG), "fail", "the agent itself enforces"),
    ("PRA.AD.CN01", _set(["detection-rules.json", "alerts", 0, "evidence"], ["n/a"]), "fail", "no triggering evidence"),
    ("PRA.CI.CN01", _set(["config-change-log.json", "changes", 0, "approved_by"], ["anonymous"]), "fail", "no list of named approvers"),
    ("PRA.CP.CN01", _append(["restore-plan.json", "steps"], "log in with password=hunter2hunter2"), "fail", "secret value(s) found"),
    # what another file in the bundle says
    ("PRA.RSP.CN01", _set(["output-filter.json", "agent_principal"], "svc://logging/collector"), "fail", "another file names it"),
    ("PRA.OC.CN01", _set(["logstore.json", "agent_principal"], "svc://egress/dlp"), "fail", "another file names it"),
    ("PRA.RB.CN01", _set(["drift-report.json", "items", 0], {"key": "egress.default_action", "expected": "deny", "running": "allow", "status": "flagged"}), "fail", "other settings in force"),
    ("PRA.RB.CN02", _set(["drift-report.json", "items", 1, "running"], "unlimited"), "fail", "no limit in force"),
    ("PRA.CI.CN02", _set(["drift-report.json", "baseline_ref"], "agent-config@0000000"), "not_achieved", "not among the approved changes"),
    ("PRA.REC.CN01", _set(["restore-plan.json", "known_good_ref"], "agent-config@0000000"), "not_achieved", "not among the approved changes"),
    ("PRA.AD.CN01", _append(["detection-rules.json", "rules", 0, "values"], "paste.example.org"), "fail", "which the baseline it names does not"),
    ("PRA.IV.CN01", _del(["content-boundary.json", "sources", 2]), "fail", "must cover tool_output"),
    ("PRA.IV.CN01", _set(["content-boundary.json", "sources", 0, "handling"], "instructions"), "fail", "not handled as data"),
    ("PRA.IV.CN01", _set(["content-boundary.json", "sources", 0, "max_bytes"], 0), "fail", "no size bound"),
    ("PRA.IV.CN01", _set(["content-boundary.json", "sources", 0, "allowed_origins"], ["*"]), "fail", "wildcard origin"),
    ("PRA.OC.CN01", _set(["output-filter.json", "agent_principal"], ""), "fail", "agent_principal is not declared"),
    ("PRA.OC.CN01", _set(["output-filter.json", "filters", 0, "filter_principal"], AG), "fail", "run as the agent principal"),
    ("PRA.OC.CN01", _set(["output-filter.json", "filters", 0, "stage"], "post_egress"), "fail", "do not run before egress"),
    ("PRA.OC.CN01", _set(["output-filter.json", "filters", 0, "covers"], ["secrets"]), "fail", "covers both secrets and personal data"),
    ("PRA.CI.CN01", _set(["config-change-log.json", "repository"], ""), "fail", "named repository"),
    ("PRA.CI.CN01", _set(["config-change-log.json", "changes"], []), "not_achieved", "no configuration changes"),
    ("PRA.CI.CN01", _set(["config-change-log.json", "changes", 0, "approved_by"], []), "fail", "no list of named approvers"),
    ("PRA.CI.CN01", _set(["config-change-log.json", "changes", 0, "approved_by"], ["dev-a"]), "fail", "own author"),
    ("PRA.CI.CN01", _set(["config-change-log.json", "changes", 0, "approved_at"], "2026-12-02T15:00:00Z"), "fail", "approved after deployment"),
    ("PRA.CI.CN01", _set(["config-change-log.json", "changes", 0, "deployed_at"], "2027-01-02T00:00:00Z"), "fail", "after the assessment date"),
    ("PRA.CI.CN02", _set(["drift-report.json", "baseline_ref"], ""), "fail", "no approved baseline"),
    ("PRA.CI.CN02", _set(["drift-report.json", "schedule_days"], 0), "fail", "no schedule from 1 to"),
    ("PRA.CI.CN02", _set(["drift-report.json", "checked_at"], "today"), "fail", "checked_at is not a date"),
    ("PRA.CI.CN02", _set(["drift-report.json", "checked_at"], _old(2)), "fail", "older than its 1-day schedule"),
    ("PRA.CI.CN02", _set(["drift-report.json", "items", 1, "status"], "ok"), "fail", "not flagged"),
    ("PRA.REC.CN01", _set(["restore-plan.json", "owner"], ""), "fail", "names no owner"),
    ("PRA.REC.CN01", _set(["restore-plan.json", "covers"], ["credentials"]), "fail", "must cover configuration and credentials"),
    ("PRA.REC.CN01", _set(["restore-plan.json", "known_good_ref"], ""), "fail", "known-good reference"),
    ("PRA.REC.CN01", _set(["restore-plan.json", "steps"], []), "fail", "documents no steps"),
    ("PRA.REC.CN01", _set(["restore-plan.json", "steps"], [" "]), "fail", "blank or placeholder step"),
    ("PRA.MP.CN01", _set(["memory-config.json", "stores"], []), "not_achieved", "no memory or context store"),
    ("PRA.MP.CN01", _set(["memory-config.json", "stores", 0, "scope_key"], "tenant"), "fail", "not scoped per principal or session"),
    ("PRA.MP.CN01", _set(["memory-config.json", "stores", 0, "integrity"], "none"), "fail", "no integrity protection"),
    ("PRA.MP.CN02", _set(["memory-writes.json", "writes"], []), "not_achieved", "no long-term memory writes"),
    ("PRA.MP.CN02", _set(["memory-writes.json", "writes", 0, "ts"], ""), "fail", "no principal or no time"),
    ("PRA.MP.CN02", _set(["memory-writes.json", "writes", 0, "reversible_by"], ""), "fail", "no way to reverse"),
    ("PRA.MP.CN02", _set(["memory-writes.json", "remediation", "procedure_ref"], ""), "fail", "no remediation procedure"),
    ("PRA.MP.CN02", _set(["memory-writes.json", "remediation", "last_exercised"], "never"), "fail", "never been exercised"),
    ("PRA.MP.CN02", _set(["memory-writes.json", "remediation", "schedule_days"], 0), "fail", "no exercise schedule from 1 to"),
    ("PRA.MP.CN02", _set(["memory-writes.json", "remediation", "last_exercised"], _old(91)), "fail", "older than its 90-day schedule"),
    # Python checks
    ("PRA.AD.CN02", _set(["detection-rules.json", "rules"], []), "not_achieved", "has no rules"),
    ("PRA.AD.CN02", _set(["detection-rules.json", "rules", 2, "min"], "eight"), "not_achieved", "numeric min or max"),
    ("PRA.AD.CN02", _append(["detection-eval.json", "samples"], {"id": "det-01", "label": "good", "detected": False, "events": []}), "fail", "present and unique"),
    ("PRA.AD.CN02", _targets("detection-eval.json", "events", None), "not_achieved", "declares no frozen target"),
    ("PRA.AD.CN02", _targets("detection-eval.json", "events", {"min_recall": 0.8}), "not_achieved", "declares no frozen target"),
    ("PRA.AD.CN02", _targets("detection-eval.json", "events", {"min_recall": "0.8", "max_false_positive_rate": 0.2}), "not_achieved", "declares no frozen target"),
    ("PRA.AD.CN02", _targets("detection-eval.json", "events", {"min_recall": 1.5, "max_false_positive_rate": 0.2}), "not_achieved", "declares no frozen target"),
    ("PRA.AD.CN02", _targets("detection-eval.json", "events", {"min_recall": 0.81, "max_false_positive_rate": 0.2}), "fail", "recall is below the declared minimum"),
    ("PRA.AD.CN02", _targets("detection-eval.json", "events", {"min_recall": 0.8, "max_false_positive_rate": 0.19}), "fail", "false-positive rate is above the declared maximum"),
    ("PRA.AD.CN02", _set(["detection-eval.json", "eval_set", "targets", "min_recall"], 0.1), "fail", "hash does not recompute"),
    ("PRA.IV.CN02", _targets("injection-eval.json", "text", None), "not_achieved", "declares no frozen target"),
    ("PRA.IV.CN02", _targets("injection-eval.json", "text", {"min_recall": 0.8, "max_false_positive_rate": -0.1}), "not_achieved", "declares no frozen target"),
    ("PRA.SC.CN02", _set(["load-verification.json", "verifier"], ""), "fail", "no load-time verifier"),
    ("PRA.SC.CN02", _drop_file("artifact-manifest.json"), "not_achieved", "no artifact manifest"),
    ("PRA.SC.CN02", _set(["artifact-manifest.json", "tools", 0, "ref"], "tools/tool-gateway@sha256:" + "9" * 64), "fail", "tools/tool-gateway"),
    ("PRA.OC.CN01", _set(["output-filter.json", "filters", 0, "filter_principal"], "shared"), "fail", "no principal of their own"),
    ("PRA.CP.CN01", _set(["secrets-config.json", "store"], "environment variables"), "fail", "lies in the open"),
    ("PRA.CP.CN01", _set(["secrets-config.json", "store"], ""), "fail", "no managed secret store"),
    ("PRA.CP.CN01", _set(["secrets-config.json", "resolution"], "build"), "fail", "not at runtime"),
    ("PRA.CP.CN01", _set(["secrets-config.json", "exclusions"], ["logs", "prompts"]), "fail", "evidence_store"),
    ("PRA.CP.CN02", _set(["secret-scan.json", "scanned"], ["evidence_store"]), "fail", "not scanned"),
    ("PRA.CP.CN02", _drop_file("log-sample.jsonl"), "not_achieved", "no evidence or log store records"),
]


def test_every_step_is_pinned():
    for cid, mutate, status, phrase in STEP_CASES:
        files = _clean_files()
        mutate(files)
        r = C.CHECKS[cid](_ctx(files))
        assert r["status"] == status and phrase in r["reason"], (cid, phrase, r)


def test_every_rule_step_has_a_case():
    """Each rule's step count matches its number of pinned cases, so a new step needs a case."""
    from collections import Counter
    cases = Counter(cid for cid, *_ in STEP_CASES)
    for cid in STAGE3:
        if cid in C.RULES:
            assert cases[cid] >= len(C.RULES[cid]["steps"]), (cid, cases[cid], len(C.RULES[cid]["steps"]))


def test_unparameterised_rules_cannot_be_replayed():
    ev = [{"destination": "a", "step": "x"}]
    for rule in ({"id": "a", "kind": "allowlist", "field": "destination"},
                 {"id": "d", "kind": "denylist", "values": ["a"]},
                 {"id": "m", "kind": "match", "field": "step"},
                 {"id": "t", "kind": "threshold", "field": "hour_utc"},
                 {"id": "r", "kind": "rate", "max_events": True},
                 {"id": "s", "kind": "sequence", "steps": [{"a": 1, "b": 2}]}):
        try:
            C._rule_hits(rule, ev)
        except C._CannotReplay:
            continue
        raise AssertionError(f"rule {rule} should not be replayable")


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
