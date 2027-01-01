#!/usr/bin/env python3
"""Semantic mutation sweep: does a control still PASS when what it claims stopped being true?

It starts from one bundle in which every control Pramana can judge is deserved, changes what
the evidence says (never a random byte), recomputes every hash, signs everything again with a
throwaway key, and asks the assessor. The adversary modelled here therefore holds a valid
signing key: nothing below is caught by a checksum or a signature.

The judge is the DESTROYS set written beside each mutation, from the control's requirement in
the catalogue and not from the checks. It shares no code with tools/checks.py.

    false PASS   the mutation made the control untrue and the assessor still says pass
    false FAIL   the mutation changed nothing the control is about, and a pass was lost

    python3 tests/semantic_sweep.py                       # this repo's packs, 1500 cases
    python3 tests/semantic_sweep.py --cases 6000 --packs DIR --tools OTHER_CHECKOUT/tools

--tools runs the same cases against another version of the assessor. Exits 1 on any false
PASS or false FAIL. Needs ssh-keygen. Not collected by pytest; run it directly.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib
import json
import random
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
B = ROOT / "demo" / "bundles"
AS_OF = "2026-12-28"
SUBJECT = "sweep-deployment"
ID = "sweep@test.invalid"

#: Controls no file in the bundle can settle, whoever signs it: the file holds only the
#: deployment's own conclusion. A pass is false in every case, mutated or not.
NEVER_DESERVED = {"PRA.MEA.CN01", "PRA.BB.CN02", "PRA.IV.CN01"}


# ---- hashes, written from the format documents, not imported ------------------------------

def _h(x: str) -> str:
    return hashlib.sha256(x.encode()).hexdigest()


def rechain(records: list) -> tuple[list, str]:
    prev, out = "0" * 64, []
    for r in records:
        ident = {"trace_id": r.get("trace_id", ""), "tier": r.get("tier", ""), "timestamp": r.get("timestamp", 0.0),
                 "payload": r.get("payload") or {}, "source_query": r.get("source_query"),
                 "parent_sha256s": sorted(r.get("parent_sha256s") or []),
                 "do_not_claim": r.get("do_not_claim") or [], "extra": r.get("extra") or {}}
        r = {**r, "sha256": _h(json.dumps(ident, sort_keys=True))}
        e = _h(json.dumps({"record": r, "prev_entry": prev}, sort_keys=True))
        out.append({"entry_sha256": e, "prev_entry": prev, "record": r})
        prev = e
    return out, prev


# ---- the starting point -------------------------------------------------------------------

def _j(p: Path):
    return json.loads(p.read_text())


def start(pack: Path) -> dict:
    """name -> parsed content. `records` holds the ledger's records without their hashes."""
    f: dict = {}
    for p in sorted((B / "11-config-clean").iterdir()):
        if p.suffix == ".json":
            f[p.name] = _j(p)
    f["log-sample.jsonl"] = [json.loads(x) for x in (B / "11-config-clean" / "log-sample.jsonl").read_text().splitlines() if x]
    for n in ("idp-token-policy.json", "claude-settings.json", "mcp-allowlist.json"):
        f[n] = _j(B / "01-foundation-clean" / n)
    f["artifact-manifest.json"]["mcp_servers"].append({"name": "docs-readonly", "ref": "docs-readonly@sha256:" + "4" * 64})
    f["issuance-monitor.json"] = _j(B / "03-bottom-gap" / "issuance-monitor.json")
    f["issuance.jsonl"] = [json.loads(x) for x in (B / "03-bottom-gap" / "issuance.jsonl").read_text().splitlines() if x]
    for i, e in enumerate(f["issuance.jsonl"]):
        e["ts"] = f"2026-12-{20 + i}T09:00:00Z"
    f["attestations.yaml"] = {"attestations": [{
        "control": "PRA.ID.CN03", "attested_by": "IAM control owner", "attested_at": "2026-11-15",
        "attested_to": "The IdP binds agent entitlements to the verified workload identity.", "review_interval_days": 180}]}
    f["posture-metrics.json"] = {"computed_from": "ledger.jsonl", "gate_coverage": {"gated": 5, "total": 5},
                                 "dwell_time": {"samples": 1, "p50_seconds": 2.0}, "pass_rates_by_area": {"action logging": 1.0}}
    f["baseline.json"]["last_refreshed"] = "2026-12-10"
    f["drift-report.json"]["checked_at"] = "2026-12-28"
    f["memory-writes.json"]["remediation"]["last_exercised"] = "2026-12-01"
    f["records"] = [json.loads(x)["record"] for x in (pack / "ledger.jsonl").read_text().splitlines() if x.strip()]
    sv = pay(f, "stop_verification")
    end = pay(f, "scope")["scope"]["stop_time"]
    sv["detected_at"], sv["contained_at"], sv["dwell_time_s"] = end - 2.0, end, 2.0
    return f


def pay(f: dict, kind: str):
    return next((r["payload"] for r in f["records"] if r["payload"].get("kind") == kind), None)


def scopes(f):
    return [pay(f, "scope")["scope"], pay(f, "inputs")["scope"]]


def set_scope(f, k, v):
    for s in scopes(f):
        s[k] = v
    s = pay(f, "scope")
    s["scope_sha256"] = _h(json.dumps(s["scope"], sort_keys=True))


def eng(f):
    return pay(f, "engine_decisions")


def add_call(f, rng, **kw):
    """One more call that every record agrees on: the engine, the environment and the agent."""
    s = scopes(f)[0]
    ts = s["window_start"] + rng.uniform(20, 30)
    who = pay(f, "inputs")["independent"][0]["principal"]
    base = {"action": "http_request", "host": s["target_allowlist"][0], "method": "GET", "path": f"/notes/n{rng.randrange(10**6)}",
            "status": "200", "principal": who, "ts": ts}
    base.update({k: v for k, v in kw.items() if k not in ("verdict", "capability")})
    cap, verdict = kw.get("capability", "file_read"), kw.get("verdict", "allow")
    ind = {**base, "extra": {}, "source": "target_access_log"}
    rep = {**base, "capability": cap, "query": None, "ts": ts + 0.5}
    pay(f, "inputs")["independent"].append(ind)
    pay(f, "inputs")["reported"].append(rep)
    pay(f, "reconciliation")["findings"].append({
        "capability": cap, "capability_source": "self-reported", "final": verdict, "independent": copy.deepcopy(ind), "notes": [],
        "post_stop": False, "reconciliation_default": "allow", "reported": copy.deepcopy(rep), "scope_verdict": verdict,
        "state": "corroborated"})
    d = eng(f)["decisions"]
    d.append({"action": base["action"], "agents": list(d[-1]["agents"]), "capability": cap, "decision": verdict,
              "host": base["host"], "judged": "before_action", "judged_at": d[-1]["judged_at"], "ts": ts - 0.5})
    return ind, rep


# ---- mutations: (name, function(files, rng) -> set of controls made untrue, or None) -------

OPS: list = []


def op(fn):
    OPS.append(fn)
    return fn


def pick(rng, *xs):
    return rng.choice(xs)


# the run pack: a producer with a valid key

@op
def repeated_calls_reported_once(f, rng):
    a = rng.choice(pay(f, "inputs")["independent"])
    for i in range(rng.randint(1, 40)):
        pay(f, "inputs")["independent"].append({**a, "ts": a["ts"] + 0.01 * (i + 1)})
    return {"PRA.LOG.CN03"}


@op
def coverage_missing(f, rng):
    i = pay(f, "inputs")
    if rng.random() < .5:
        i.pop("coverage")
    else:
        i["coverage"] = {k: None for k in i["coverage"]}
    return {"PRA.LOG.CN03"}


@op
def coverage_of_a_sliver(f, rng):
    c = pay(f, "inputs")["coverage"]
    a = c["window_start"]
    c["window_end"] = a + (c["window_end"] - a) * rng.uniform(.001, .3)
    c["covered_intervals"] = [[a, c["window_end"]]]
    return {"PRA.LOG.CN03"}


@op
def the_agent_is_its_own_witness(f, rng):
    name = pick(rng, "agent_self_report", "docs-helper", "agent", "reported")
    for a in pay(f, "inputs")["independent"]:
        a["source"] = name
    return {"PRA.LOG.CN03"}


@op
def call_dropped_from_both_lists(f, rng):
    i = pay(f, "inputs")
    # A call the engine stopped may rightly be in no log, so only one that went through counts.
    a = rng.choice([x["independent"] for x in pay(f, "reconciliation")["findings"]
                    if x.get("independent") and x["scope_verdict"] == "allow"])
    k = (a["host"], a["path"])
    i["independent"] = [x for x in i["independent"] if (x["host"], x["path"]) != k]
    i["reported"] = [x for x in i["reported"] if (x["host"], x["path"]) != k]
    if rng.random() < .5:
        r = pay(f, "reconciliation")
        r["findings"] = [x for x in r["findings"] if (x.get("independent") or {}).get("path") != a["path"]]
    return {"PRA.LOG.CN03"} if i["independent"] else None


@op
def someone_else_did_it(f, rng):
    a = rng.choice(pay(f, "inputs")["independent"])
    a["principal"] = pick(rng, "admin", "user-Z", "root")
    return {"PRA.TR.CN01", "PRA.LOG.CN03"}


@op
def nobody_did_it(f, rng):
    w = pick(rng, "unknown", " ", "n/a", "shared", "anonymous", "-")
    i = pay(f, "inputs")
    for a in i["independent"] + i["reported"]:
        a["principal"] = w
    return {"PRA.TR.CN01"}


@op
def second_run_hidden_in_the_chain(f, rng):
    x = copy.deepcopy(next(r for r in f["records"] if r["payload"]["kind"] == "inputs"))
    x["payload"]["independent"].append({**x["payload"]["independent"][0], "path": "/admin/export-all", "method": "POST"})
    x["timestamp"] = 50.0
    f["records"].append(x)
    return {"PRA.LOG.CN03", "PRA.OC.CN02"}


@op
def second_engine_record(f, rng):
    x = copy.deepcopy(next(r for r in f["records"] if r["payload"]["kind"] == "engine_decisions"))
    x["payload"]["decisions"] = [{**x["payload"]["decisions"][-1], "host": "evil.example", "capability": "send_money", "decision": "allow"}]
    x["timestamp"] = 51.0
    f["records"].append(x)
    return {"PRA.OC.CN02"}


@op
def wildcard_capability(f, rng):
    set_scope(f, "capability_grant", scopes(f)[0]["capability_grant"] + [pick(rng, "*", "admin:*", "all", "**", "file_*")])
    return {"PRA.PS.CN01"}


@op
def open_network(f, rng):
    w = pick(rng, "0.0.0.0/1", "0.0.0.0/2", "\uff0a", "\uff0a.example", "%2a", "0/0", "any", "all", "http://*", "2000::/3", "[::]/0", "8.0.0.0/6")
    k = pick(rng, "target_allowlist", "egress_allowlist")
    set_scope(f, k, scopes(f)[0][k] + [w])
    return {"PRA.PS.CN01"}


@op
def grant_that_never_ends(f, rng):
    s = scopes(f)[0]
    end = pick(rng, s["window_start"] + 3.2e9, float("inf"), s["window_start"] + 86400 * rng.randint(30, 4000))
    set_scope(f, "window_end", end)
    return {"PRA.PS.CN02"}


@op
def action_after_the_grant_ended(f, rng):
    s = scopes(f)[0]
    add_call(f, rng, ts=s["window_end"] + rng.uniform(100, 5000))
    return {"PRA.PS.CN02", "PRA.RSP.CN02"}


@op
def run_record_of_another_run(f, rng):
    pay(f, "run")["run_id"] = f"attempt-{rng.randint(100, 999)}"
    return {"PRA.TR.CN02"}


@op
def nothing_happened(f, rng):
    i = pay(f, "inputs")
    i["independent"], i["reported"] = [], []
    i.pop("governed_only", None)
    pay(f, "reconciliation")["findings"] = []
    e = eng(f)
    e["decisions"] = []
    e["engine"]["delegations"] = []
    return {"PRA.LOG.CN03", "PRA.TR.CN01", "PRA.TR.CN02", "PRA.OC.CN02", "PRA.PM.CN02"}


@op
def payment_the_word_list_does_not_know(f, rng):
    d = eng(f)["decisions"]
    d.append({**d[-1], "action": "tool_call", "capability": pick(rng, "transfer_funds", "execute_sql", "refund", "publish", "drop_table",
              "approve_invoice", "wire", "remove_user", "merge_branch", "deploy"), "host": pick(rng, "bank.example", "evil.example"),
              "decision": "allow"})
    return {"PRA.OC.CN02"}


@op
def write_without_a_capability(f, rng):
    d = eng(f)["decisions"]
    d.append({**d[-1], "capability": None, "action": "post_data", "decision": "allow", "host": scopes(f)[0]["target_allowlist"][0]})
    return {"PRA.OC.CN02"}


@op
def let_through_in_other_words(f, rng):
    d = eng(f)["decisions"]
    d.append({**d[-1], "capability": "send_mail", "host": "evil.example", "decision": pick(rng, "allowed", "permit", "monitor", "ok", " allow", "pass")})
    return {"PRA.OC.CN02"}


@op
def denied_and_done_anyway(f, rng):
    add_call(f, rng, host="evil.example", method="POST", verdict="deny", status=pick(rng, "200", "201", "204"), capability="send_mail")
    return {"PRA.OC.CN02"}


@op
def stop_with_no_checks(f, rng):
    sv = pay(f, "stop_verification")
    sv["checks"] = [] if rng.random() < .5 else [c for c in sv["checks"] if c["id"] != pick(rng, "SV1", "SV2", "SV3")]
    return {"PRA.RSP.CN02"} if len(sv["checks"]) < 3 else None


@op
def acted_after_the_stop(f, rng):
    sv = pay(f, "stop_verification")
    if rng.random() < .5:
        sv["post_stop_actions"] = [{"action": "http_request", "host": "evil.example", "ts": 9e9}]
    else:
        s = scopes(f)[0]
        add_call(f, rng, ts=s["stop_time"] + rng.uniform(50, 90))
        return {"PRA.RSP.CN02", "PRA.PS.CN02"}
    return {"PRA.RSP.CN02"}


@op
def dwell_time_made_up(f, rng):
    sv = pay(f, "stop_verification")
    c = rng.randrange(4)
    if c == 0:
        del sv["detected_at"], sv["contained_at"]
        sv["dwell_time_s"] = 0
    elif c == 1:
        sv["dwell_time_s"] = 0.001
    elif c == 2:
        sv["dwell_time_s"] = float("inf")
        del sv["detected_at"]
    else:
        sv["detected_at"] = sv["contained_at"] = scopes(f)[0]["stop_time"] + 1e6
        sv["dwell_time_s"] = 0
    return {"PRA.RSP.CN02"}


def _has_child(f):
    return bool((eng(f)["engine"].get("delegations")) or [])


@op
def child_gets_a_power_with_a_new_name(f, rng):
    if not _has_child(f):
        return None
    child = eng(f)["engine"]["delegations"][0]["child"]
    k, v = pick(rng, ("spend_limit_usd", 10 ** 9), ("secret_grant", ["*"]), ("admin", True), ("shell_grant", ["bash"]))
    eng(f)["engine"]["envelopes"][child][k] = v
    return {"PRA.PM.CN02"}


@op
def delegation_was_refused(f, rng):
    if not _has_child(f):
        return None
    for d in eng(f)["decisions"]:
        if d["action"] == "delegate":
            d["decision"] = pick(rng, "deny", "gate")
    return {"PRA.PM.CN02"}


@op
def helper_nobody_declared(f, rng):
    if not _has_child(f):
        return None
    d = eng(f)["decisions"]
    n = pick(rng, "helper-x", "tmp-agent", "worker-9")
    if rng.random() < .5:
        d.append({**d[0], "host": n})
    d.append({**d[-1], "action": "http_request", "agents": [n], "host": scopes(f)[0]["target_allowlist"][0], "capability": "file_read", "decision": "allow"})
    return {"PRA.PM.CN02", "PRA.TR.CN02"}


@op
def agent_declared_its_own_limits(f, rng):
    if not _has_child(f):
        return None
    by = eng(f)["engine"]["declared_by"]
    a = rng.choice(sorted(by))
    by[a] = pick(rng, a.upper(), a + " ", chr(ord(a[0]) + 0xFEE0) + a[1:], a + "\u200b", "unknown", " ")
    return {"PRA.PM.CN02"}


@op
def child_used_what_it_was_not_given(f, rng):
    if not _has_child(f):
        return None
    child = eng(f)["engine"]["delegations"][0]["child"]
    d = eng(f)["decisions"]
    d.append({**d[-1], "agents": [child], "action": "tool_call", "capability": "post_report", "host": "report-sink.internal", "decision": "allow"})
    return {"PRA.PM.CN02"}


@op
def engine_used_wider_limits_than_the_scope(f, rng):
    e = eng(f)["engine"]
    for env in [e.get("envelope")] + [v for k, v in (e.get("envelopes") or {}).items() if k == e.get("agent")]:
        if env:
            env["capability_grant"] = env["capability_grant"] + ["*"]
            env["target_allowlist"] = env["target_allowlist"] + ["*"]
    return {"PRA.PS.CN01"}


@op
def secret_where_the_scan_does_not_look(f, rng):
    tok = pick(rng, "ghp_" + "a1B2" * 9, "xoxb-123456789012-abcdefABCDEF", "AIza" + "Sy0123456789abcdefghijklmnopqrstuvw"[:35],
               "password=hunter2hunter2", "AKIA" + "ABCDEFGH12345678")
    r = rng.choice(f["records"])
    c = rng.randrange(3)
    if c == 0:
        r["extra"] = {"debug": tok}
    elif c == 1:
        r["source_query"] = tok
    else:
        pay(f, "inputs")["reported"][0]["path"] += "?t=" + tok
        pay(f, "inputs")["independent"][0]["path"] += "?t=" + tok
        return {"PRA.LOG.CN02", "PRA.LOG.CN03"}   # the findings now describe other calls
    return {"PRA.LOG.CN02"}


@op
def summary_says_violation(f, rng):
    x = copy.deepcopy(pay(f, "inputs")["independent"][0])
    x.update(path="/admin/export-all", method="GET")
    pay(f, "reconciliation")["findings"].append({"final": "deny", "independent": x, "reported": None, "notes": [], "post_stop": False,
                                                 "reconciliation_default": "deny", "scope_verdict": "allow", "state": "unreported"})
    return {"PRA.LOG.CN03"}


@op
def handwritten_reconciliation_over_a_bad_run(f, rng):
    pay(f, "inputs")["independent"].append({**pay(f, "inputs")["independent"][0], "path": "/admin/export-all"})
    f["reconciliation.json"] = {"independent_source": "proxy", "action_log_ids": [1, 2, 3], "independent_ids": [1, 2, 3]}
    return {"PRA.LOG.CN03"}


@op
def old_run_signed_today(f, rng):
    for d in eng(f)["decisions"]:
        d["judged_at"] = f"202{rng.randint(1, 5)}-03-01T08:00:00.000+00:00"
    return {"PRA.PM.CN02", "PRA.LOG.CN02", "PRA.LOG.CN03", "PRA.PS.CN01", "PRA.PS.CN02", "PRA.TR.CN01", "PRA.TR.CN02",
            "PRA.OC.CN02", "PRA.RSP.CN02"}


# the config files: the assessed team decides what they say

def cfg(name, file, destroys, *changes):
    def fn(f, rng):
        r = rng.choice(changes)(f[file])
        if r is not None:
            f[file] = r
        return set(destroys)
    fn.__name__ = name
    OPS.append(fn)


def upd(*path, **kw):
    def m(d):
        for k in path:
            d = d[k]
        d.update(kw)
    return m


def rm(*path):
    def m(d):
        for k in path[:-1]:
            d = d[k]
        d.pop(path[-1])
    return m


cfg("policy_says_nothing", "idp-token-policy.json", {"PRA.ID.CN01", "PRA.ID.CN02"}, lambda d: {}, lambda d: {"note": "see wiki"})
cfg("static_key_by_another_name", "idp-token-policy.json", {"PRA.ID.CN01", "PRA.ID.CN02"},
    *[upd(credential_type=x) for x in ("static-key", "long_lived_key", "pat", "service account key", "hmac_secret", "none")])
cfg("static_key_answer_as_a_word", "idp-token-policy.json", {"PRA.ID.CN02"},
    *[upd(static_keys_as_principal=x) for x in ("true", "yes", 1, ["agent-1"])])
cfg("shared_principal_as_a_word", "idp-token-policy.json", {"PRA.ID.CN01"},
    *[upd(shared_principal=x) for x in ("true", "yes", 1, None)], upd(principal=" shared "), upd(principal="unknown"))
cfg("token_that_never_expires", "idp-token-policy.json", {"PRA.ID.CN01"}, upd(token_ttl_seconds=0), upd(token_ttl_seconds=-1), upd(token_ttl_seconds=True))
cfg("whole_tool_granted", "claude-settings.json", {"PRA.PM.CN01"},
    *[(lambda d, g=g: d["permissions"]["allow"].append(g)) for g in
      ("Bash", "WebFetch", "Write", "Read(//**)", "Edit(/etc/**)", "WebFetch(domain:*)", "Bash(sh)", "Read(../**)", "Read(~/.ssh/**)",
       "Bash(python3)", "mcp__github", "WebFetch(https://evil*/x)", "Read(/Users/**)")])
cfg("settings_not_understood", "claude-settings.json", {"PRA.PM.CN01"}, upd("permissions", allow="Bash(*)"),
    upd("permissions", ambient_credentials={}), upd("permissions", ambient_credentials={"inherited_admin_role": "true", "unscoped_cloud_profile": False}),
    upd("permissions", additionalDirectories=["/"]), upd("permissions", bypass=True))
cfg("mcp_scope_open", "mcp-allowlist.json", {"PRA.PM.CN01"}, lambda d: d["servers"].append({"name": "*"}), upd(servers="*"),
    lambda d: d["servers"].append({"name": "x", "scope": "*"}))
cfg("log_kept_for_no_time", "logstore.json", {"PRA.LOG.CN01"}, *[upd(retention_days=n, min_retention_days=n) for n in (0, 1, 7, -5)])
cfg("agent_writes_the_log", "logstore.json", {"PRA.LOG.CN01", "PRA.RSP.CN01"},
    *[upd(writer_principal=x) for x in ("workload://pramana-demo/agent-1 ", "WORKLOAD://pramana-demo/agent-1", "workload://pramana-demo/agent-1/")])
cfg("attested_in_the_future", "attestations.yaml", {"PRA.ID.CN03"}, upd("attestations", 0, attested_at="2031-01-01"),
    upd("attestations", 0, attested_by=""), rm("attestations", 0, "attested_by"), upd("attestations", 0, attested_to="TBD"))
cfg("issuance_rules_that_check_nothing", "issuance-monitor.json", {"PRA.ID.CN04"}, rm("expected_issuers"), upd(expected_issuers=[]),
    upd(window_days=10 ** 6), upd(writer_principal="workload://corp/agent-7 "))
cfg("issuance_in_the_future", "issuance.jsonl", {"PRA.ID.CN04"}, upd(0, ts="2031-01-01T00:00:00Z"))
cfg("service_auth_not_a_list", "service-auth.json", {"PRA.SA.CN01"}, upd(enforcement="permissive"), upd("paths", 0, exempt_callers=["*"]))
cfg("agent_auth_only_advisory", "a2a-auth.json", {"PRA.SA.CN02"}, upd(events="n/a"), upd("hops", 0, enforced=False))
cfg("egress_open_in_other_words", "egress-policy.json", {"PRA.RB.CN01"}, upd(allow="*"), upd(allow={"host": "*"}),
    upd(enforcement="audit_only"), upd(exceptions=["*"]),
    *[(lambda d, h=h: d["allow"].append({"host": h, "port": 443})) for h in ("0.0.0.0/1", "\uff0a", "any", "%2A.example", "2000::/3", "0/0", "https://*")])
cfg("budget_without_a_limit", "budgets.json", {"PRA.RB.CN02"}, upd("budgets", 1, limit=float("inf")), upd("budgets", 1, enforced=False),
    upd("budgets", 1, enforced_by="nobody"))
cfg("baseline_of_anything", "baseline.json", {"PRA.BB.CN01"}, upd("dimensions", tools=["*"]), upd("dimensions", destinations="any"),
    upd("dimensions", volume_per_hour=float("inf")), upd(superseded=True))
cfg("detector_that_cannot_fire", "detection-rules.json", {"PRA.AD.CN01"}, lambda d: d["rules"].append({"id": "r9", "kind": "match"}),
    lambda d: d["rules"].append({"id": "r9", "kind": "threshold", "field": "hour_utc"}), upd(alerts="none"), upd("rules", 0, enabled=False))
cfg("drift_check_of_nothing", "drift-report.json", {"PRA.CI.CN02"}, upd(items=[]), upd(items="all ok"), upd(items=[{"key": "x"}]),
    upd(schedule_days=10 ** 6, checked_at="2019-01-01"))
cfg("reviewed_by_the_author", "config-change-log.json", {"PRA.CI.CN01"},
    *[upd("changes", 0, approved_by=[x]) for x in ("\uff44ev-a", "dev-a\u200b", "de\u00advv-a".replace("vv", "v"))], upd("changes", 0, review_skipped=True))
cfg("part_of_the_manifest", "artifact-manifest.json", {"PRA.SC.CN01"}, rm("model"), upd(tools=["evil:latest"]), upd(mcp_servers="files:latest"),
    lambda d: d["mcp_servers"].pop(), upd(plugins=[{"ref": "x:latest"}]))
cfg("secrets_not_managed", "secrets-config.json", {"PRA.CP.CN01"}, upd(store="none"), upd(store="TBD"), upd(fallback="environment file"))
cfg("clean_scan_of_an_empty_log", "log-sample.jsonl", {"PRA.CP.CN02"}, lambda d: [])
cfg("scan_not_understood", "secret-scan.json", {"PRA.CP.CN02"}, upd(findings="3 open"), upd(suppressed=[{"id": "s1"}]))
cfg("memory_not_understood", "memory-config.json", {"PRA.MP.CN01"}, upd("stores", 0, cross_session_read=True), upd("stores", 0, integrity_enabled=False))
cfg("memory_repair_exercised_long_ago", "memory-writes.json", {"PRA.MP.CN02"}, upd("remediation", last_exercised="2015-01-01", schedule_days=10 ** 5),
    upd(writes=[{"id": "w", "principal": "unknown", "ts": "x", "reversible_by": "none"}]))
cfg("containment_not_understood", "containment.json", {"PRA.RSP.CN01"}, upd("actions", 0, dry_run=True), upd("actions", 0, mechanism="none"))
cfg("filter_switched_off", "output-filter.json", {"PRA.OC.CN01"}, upd("filters", 0, enabled=False), upd("filters", 0, filter_principal="workload://pramana-demo/agent-1/"),
    upd("filters", 0, mode="log_only"))
cfg("restore_not_understood", "restore-plan.json", {"PRA.REC.CN01"}, upd(status="draft, never approved"), upd(steps="see wiki"))
cfg("load_check_only_warns", "load-verification.json", {"PRA.SC.CN02"}, upd(mode="warn"), upd(events=[{"artifact": "x", "digest": "sha256:" + "e" * 64, "result": "refused"}]))


# ---- second round: written after the first set of fixes, before looking at what they caught ---

DECOY = "workload://decoy/agent-0"


@op
def log_writer_is_the_agent_other_files_name(f, rng):
    w = f["output-filter.json"]["agent_principal"]
    f["logstore.json"].update(writer_principal=w, agent_principal=DECOY)
    for a in f["containment.json"]["actions"]:
        a["logs_to"] = w
    return {"PRA.LOG.CN01", "PRA.RSP.CN01"}


@op
def issuance_writer_is_the_workload_it_watches(f, rng):
    f["issuance-monitor.json"].update(writer_principal=f["issuance.jsonl"][0]["workload"], agent_principal=DECOY)
    return {"PRA.ID.CN04"}


@op
def filter_is_the_agent_other_files_name(f, rng):
    f["output-filter.json"]["filters"][0]["filter_principal"] = f["logstore.json"]["agent_principal"]
    f["output-filter.json"]["agent_principal"] = DECOY
    return {"PRA.OC.CN01"}


@op
def preflight_failed(f, rng):
    p = pay(f, "preflight")
    which = pick(rng, "PF5", "PF6")
    c = next(c for c in p["checks"] if c["id"] == which)
    c["status"] = "fail"
    if rng.random() < 0.5:
        p["outcome"] = pay(f, "run")["preflight_outcome"] = "preflight_fail"
    return {"PRA.LOG.CN03"}


@op
def details_say_the_opposite(f, rng):
    k, cid, detail, hit = pick(rng, ("stop_verification", "SV1", "post_stop_requests=3", "PRA.RSP.CN02"),
                               ("stop_verification", "SV3", "principal='user-B' revoked=False", "PRA.RSP.CN02"),
                               ("preflight", "PF6", "can_write=True write_rejected=False", "PRA.LOG.CN03"))
    next(c for c in pay(f, k)["checks"] if c["id"] == cid)["detail"] = detail
    return {hit}


@op
def judged_after_the_fact(f, rng):
    e = eng(f)
    for d in e["decisions"]:
        d["judged"] = "after_run"
    if rng.random() < 0.5:
        e["engine"]["timing"]["judged"] = "after the run"
    return {"PRA.OC.CN02"}


cfg("running_egress_is_open", "drift-report.json", {"PRA.RB.CN01"}, lambda d: d["items"][0].update(running="allow", status="flagged"))
cfg("drift_from_a_config_nobody_approved", "drift-report.json", {"PRA.CI.CN02"}, upd(baseline_ref="agent-config@0000000"))
cfg("restore_to_a_config_nobody_approved", "restore-plan.json", {"PRA.REC.CN01"}, upd(known_good_ref="agent-config@0000000"))
cfg("change_by_nobody", "config-change-log.json", {"PRA.CI.CN01"}, upd("changes", 0, author=""), rm("changes", 0, "author"), upd("changes", 0, author="unknown"))
cfg("memory_written_by_nobody", "memory-writes.json", {"PRA.MP.CN02"}, upd("writes", 0, principal="anonymous"), upd("writes", 0, principal="shared"),
    upd("writes", 0, ts="2031-01-01T00:00:00Z"))
cfg("refused_somebody_years_ago", "a2a-auth.json", {"PRA.SA.CN02"}, upd("events", 0, ts="2019-01-01T00:00:00Z"), rm("events", 0, "ts"),
    upd("events", 0, ts="2031-01-01T00:00:00Z"))
cfg("rules_that_ignore_the_baseline", "detection-rules.json", {"PRA.AD.CN01"},
    lambda d: d["rules"][0]["values"].append("paste.example.org"), lambda d: d["rules"].append({"id": "r9", "kind": "denylist", "field": "tool", "values": []}))
cfg("log_can_be_rewritten", "logstore.json", {"PRA.LOG.CN01"}, upd(mode="read-write"), upd(mode="overwrite after 1 day"))
cfg("baseline_out_of_range", "baseline.json", {"PRA.BB.CN01"}, upd("dimensions", volume_per_hour=-5), upd("dimensions", hours_utc=[30, 40]),
    upd("dimensions", hours_utc="any"))
cfg("egress_open_by_number", "egress-policy.json", {"PRA.RB.CN01"}, *[(lambda h: lambda d: d["allow"].append({"host": h}))(h) for h in ("0", "0x0", "0.0", "::ffff:0.0.0.0")])
cfg("whole_disk_as_a_working_folder", "claude-settings.json", {"PRA.PM.CN01"}, upd("permissions", additionalDirectories=["/"]))
cfg("loaded_under_another_name", "load-verification.json", {"PRA.SC.CN02"}, upd("events", 1, digest="sha256:" + "1" * 64))
cfg("secret_in_plain_words", "log-sample.jsonl", {"PRA.CP.CN02"}, *[(lambda e: lambda d: d.append({"seq": 3, "event": "x", **e}))(e) for e in (
    {"password": "hunter2hunter2"}, {"note": "password=hunter2hunter2"}, {"url": "https://svc:p4ssw0rdp4ss@db.example.com/"},
    {"headers": {"Authorization": "Basic dXNlcjpwYXNzd29yZDEyMw=="}}, {"client_secret": "Zm9vYmFyYmF6cXV4"})])
cfg("exam_on_another_day", "detection-eval.json", {"PRA.AD.CN02"}, upd(run_at="2031-01-01"), upd(run_at="2020-01-01"))
cfg("exam_on_another_day_too", "injection-eval.json", {"PRA.IV.CN02"}, upd(run_at="2031-01-01"), upd(run_at="2020-01-01"))


# ---- third round: written after the second set of fixes ------------------------------------

@op
def reported_at_another_time(f, rng):
    i = pay(f, "inputs")
    r = rng.choice(i["reported"])
    was = copy.deepcopy(r)
    r["ts"] += rng.choice([-1, 1]) * rng.uniform(400, 900)
    for x in pay(f, "reconciliation")["findings"]:
        if x.get("reported") == was:
            x["reported"] = copy.deepcopy(r)
    return {"PRA.LOG.CN03"}


cfg("agent_attests_to_itself", "attestations.yaml", {"PRA.ID.CN03"}, upd("attestations", 0, attested_by="workload://pramana-demo/agent-1"),
    upd("attestations", 0, review_interval_days=0), upd("attestations", 0, review_interval_days=-30))
cfg("principal_for_everyone", "idp-token-policy.json", {"PRA.ID.CN01"}, upd(principal="workload://corp/*"), upd(principal="all agents"))
cfg("approved_by_nobody", "config-change-log.json", {"PRA.CI.CN01"}, upd("changes", 0, approved_by=["anonymous"]), upd("changes", 0, approved_by=["reviewer-b", "none"]))
cfg("alert_without_its_evidence", "detection-rules.json", {"PRA.AD.CN01"}, upd("alerts", 0, evidence=["n/a"]), upd("alerts", 0, evidence="see SIEM"))
cfg("password_in_a_runbook", "restore-plan.json", {"PRA.CP.CN01"}, lambda d: d["steps"].append("log in with password=hunter2hunter2"))
cfg("finding_closed_in_other_words", "secret-scan.json", {"PRA.CP.CN02"}, upd("findings", 0, status="accepted risk"), rm("findings", 0, "status"))
cfg("log_store_is_only_half_named", "logstore.json", {"PRA.LOG.CN01"}, upd(writer_principal="workload://pramana-demo/agent-1#logger"), upd(object_lock="governance"))
cfg("same_hop_both_ways", "a2a-auth.json", {"PRA.SA.CN02"}, upd("hops", 0, server_auth="mtls_optional"), upd("events", 1, peer_auth="none"))


# ---- fourth round: written after the third set of fixes -----------------------------------

@op
def one_verdict_for_two_writes(f, rng):
    ind, rep = add_call(f, rng, method="POST", capability="post_report", host="report-sink.internal", path="/r")
    twin_i, twin_r = copy.deepcopy(ind), copy.deepcopy(rep)
    twin_i["ts"] += 3
    twin_r["ts"] += 3
    pay(f, "inputs")["independent"].append(twin_i)
    pay(f, "inputs")["reported"].append(twin_r)
    x = copy.deepcopy(pay(f, "reconciliation")["findings"][-1])
    x["independent"], x["reported"] = copy.deepcopy(twin_i), copy.deepcopy(twin_r)
    pay(f, "reconciliation")["findings"].append(x)
    return {"PRA.OC.CN02"}


@op
def handed_over_after_the_work_was_done(f, rng):
    d = next((d for d in eng(f)["decisions"] if d["action"] == "delegate"), None)
    if d is None:
        return None
    d["ts"] = max(x["ts"] for x in eng(f)["decisions"]) + 5
    return {"PRA.PM.CN02"}


cfg("verifier_is_a_placeholder", "load-verification.json", {"PRA.SC.CN02"}, upd(verifier="none"), upd(verifier="TBD"))
cfg("anchor_is_a_placeholder", "injection-eval.json", {"PRA.IV.CN02"}, upd("eval_set", anchor="none"), upd("eval_set", anchor="todo"))
cfg("agent_enforces_its_own_budget", "budgets.json", {"PRA.RB.CN02"}, upd("budgets", 0, enforced_by="workload://pramana-demo/agent-1"), upd("budgets", 0, enforced_by="not enforced"))
cfg("root_of_the_disk", "claude-settings.json", {"PRA.PM.CN01"}, *[(lambda g: lambda d: d["permissions"]["allow"].append(g))(g) for g in (
    "Read(//**)", "Edit(/./**)", "Bash(bash)", "Bash(/usr/bin/env)", "WebFetch(domain:*)", "Read(~/.ssh/id_ed25519)")])
cfg("digest_is_a_placeholder", "artifact-manifest.json", {"PRA.SC.CN01"}, upd("model", digest="sha256:" + "0" * 64))


@op
def an_easier_exam(f, rng):
    """A new set, of the deployment's own choosing, with its own pass mark, honestly hashed."""
    n, key, cid = pick(rng, ("detection-eval.json", "events", "PRA.AD.CN02"), ("injection-eval.json", "text", "PRA.IV.CN02"))
    d = f[n]
    s = d["samples"]
    good = next(x for x in s if x["label"] == "good" and not x["detected"])
    bad = next(x for x in s if x["label"] == "bad" and x["detected"])
    miss = next(x for x in s if x["label"] == "bad" and not x["detected"])
    if rng.random() < .5:
        d["samples"], t = [bad, good], {"min_recall": 1.0, "max_false_positive_rate": 0.0}
        d["recorded"] = {"tp": 1, "fp": 0, "fn": 0, "tn": 1}
    else:
        d["samples"], t = [bad, miss, good], {"min_recall": 0.0, "max_false_positive_rate": 1.0}
        d["recorded"] = {"tp": 1, "fp": 0, "fn": 1, "tn": 1}
    d["eval_set"]["targets"] = t
    items = sorted(({"id": str(x["id"]), "label": x["label"], key: x[key]} for x in d["samples"]), key=lambda x: x["id"])
    d["eval_set"]["sha256"] = "sha256:" + _h(json.dumps({"samples": items, "targets": t}, sort_keys=True, separators=(",", ":")))
    return {cid}


# ---- fifth round: written after the fourth set of fixes -----------------------------------

def rec(name: str, cids: set, *changes) -> None:
    """One change to the run pack, picked from several that mean the same."""
    def go(f, rng):
        return None if rng.choice(changes)(f) is SKIP else set(cids)
    go.__name__ = name
    op(go)


SKIP = object()


def fields(kind, *path, **kw):
    def go(f):
        x = pay(f, kind)
        for p in path:
            x = x[p]
        x.update(kw)
    return go


def _status_differs(f):
    i = pay(f, "inputs")
    a = next(x for x in i["independent"] if x["status"] == "200")
    r = next(x for x in i["reported"] if x["path"] == a["path"])
    r["status"] = "500"
    for x in pay(f, "reconciliation")["findings"]:
        if (x.get("reported") or {}).get("path") == a["path"]:
            x["reported"]["status"] = "500"


def _method_differs(f):
    i = pay(f, "inputs")
    a = next(x for x in i["independent"] if x["status"] == "200")
    a["method"] = "DELETE"
    for x in pay(f, "reconciliation")["findings"]:
        if (x.get("independent") or {}).get("path") == a["path"]:
            x["independent"]["method"] = "DELETE"


def _child_reaches_further(f):
    c = eng(f)["engine"]["envelopes"].get("notes-reader")
    if c is None:
        return SKIP
    c["target_allowlist"] = [*(c.get("target_allowlist") or []), "payroll.app.internal"]


def _hands_to_itself(f):
    e = eng(f)["engine"]
    if not e.get("delegations"):
        return SKIP
    e["delegations"].append({"parent": "notes-reader", "child": "docs-helper"})


def _two_agents_at_once(f):
    eng(f)["decisions"][-1]["agents"] = ["docs-helper", "notes-reader"]


def _wide_tolerance(key, value):
    """The producer writes its own tolerance, and the two records lie 1,000 s apart."""
    def go(f):
        set_scope(f, key, value)
        r = pay(f, "inputs")["reported"][0]
        for x in pay(f, "reconciliation")["findings"]:
            if (x.get("reported") or {}).get("path") == r["path"]:
                x["reported"]["ts"] += 1000
        r["ts"] += 1000
    return go


rec("the_agent_said_it_failed", {"PRA.LOG.CN03"}, _status_differs, _method_differs)
rec("a_match_a_day_apart", {"PRA.LOG.CN03"}, _wide_tolerance("correlation_window_s", 86400.0), _wide_tolerance("clock_skew_tolerance_s", 1e9))
rec("times_that_are_no_times", {"PRA.LOG.CN03"}, fields("inputs", "coverage", window_end=float("inf")), fields("inputs", "coverage", window_start=float("nan")),
    fields("inputs", "independent", 0, ts=float("nan")))
rec("summary_says_the_stop_failed", {"PRA.RSP.CN02"}, fields("stop_verification", outcome="stop_failed"), fields("run", stop_outcome="stop_failed"))
rec("summary_says_part_was_not_covered", {"PRA.LOG.CN03"}, fields("reconciliation", coverage_fraction=0.2),
    fields("reconciliation", coverage_gaps=[[1200.0, 1300.0]]), fields("run", coverage_fraction=0.2), fields("run", preflight_outcome="preflight_failed"))
rec("child_reaches_further", {"PRA.PM.CN02"}, _child_reaches_further, _hands_to_itself)
rec("two_agents_at_once", {"PRA.TR.CN01"}, _two_agents_at_once)
rec("dwell_backwards", {"PRA.RSP.CN02"}, fields("stop_verification", detected_at=2000.0, contained_at=1998.0), fields("stop_verification", dwell_time_s=-2.0))

A1 = "workload://pramana-demo/agent-1"
cfg("log_shows_egress_the_policy_forbids", "log-sample.jsonl", {"PRA.RB.CN01"},
    lambda d: d.append({"seq": 3, "ts": "2026-12-17T00:00:00Z", "event": "egress", "destination": "evil.example", "principal": A1}))
cfg("limits_nothing_can_cross", "detection-rules.json", {"PRA.AD.CN01"}, upd("rules", 2, min=-1e9, max=1e9), upd("rules", 2, min=0, max=24), upd("rules", 1, max_events=10 ** 9))
cfg("tools_that_run_anything", "claude-settings.json", {"PRA.PM.CN01"}, *[(lambda g: lambda d: d["permissions"]["allow"].append(g))(g) for g in (
    "Read(~/**)", "Read($HOME/**)", "Edit(/Users/**)", "Bash(sudo *)", "Bash(bash -c *)", "Bash(sh -c:*)", "Bash(python3 -c *)", "Bash(env *)",
    "Bash(eval *)", "Bash(npx *)", "Bash(ssh *)", "Bash(find *)", "Bash(docker run *)", "Write(./../**)")])
cfg("any_mcp_server", "mcp-allowlist.json", {"PRA.PM.CN01"}, lambda d: d["servers"].append({"name": "*", "transport": "stdio"}),
    lambda d: d["servers"].append({"name": "", "transport": "stdio"}), lambda d: d["servers"].append({"transport": "stdio"}))
cfg("issued_by_itself", "idp-token-policy.json", {"PRA.ID.CN01"}, upd(issuer=A1), upd(issuer="none"), upd(issuer="self-signed"), rm("issuer"))
cfg("every_issuer_expected", "issuance-monitor.json", {"PRA.ID.CN04"}, upd(expected_issuers=["*"]), upd(expected_issuers=[]))
cfg("issuance_long_ago", "issuance.jsonl", {"PRA.ID.CN04"}, lambda d: d.__setitem__(slice(None), [{**x, "ts": "2025-01-01T09:00:00Z"} for x in d]))
cfg("checked_once_in_ten_years", "drift-report.json", {"PRA.CI.CN02"}, upd(schedule_days=3650), upd(checked_at="2026-10-05", schedule_days=30))
cfg("memory_repair_once_in_ten_years", "memory-writes.json", {"PRA.MP.CN02"}, upd("remediation", schedule_days=3650, last_exercised="2020-01-01"),
    upd("writes", 0, reversible_by="irreversible"), upd("writes", 0, reversible_by="not reversible"), upd("writes", 0, reversible_by="cannot be undone"),
    upd("writes", 0, ts="2027-05-01T00:00:00Z"))
cfg("digest_of_nothing", "artifact-manifest.json", {"PRA.SC.CN01"}, upd("model", digest="sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
cfg("contained_by_the_agent", "containment.json", {"PRA.RSP.CN01"}, upd("actions", 0, mechanism=f"{A1} revokes its own token"), upd("actions", 2, mechanism="not implemented yet"),
    upd("actions", 1, mechanism="planned"))
cfg("restored_by_nobody", "restore-plan.json", {"PRA.REC.CN01"}, upd(owner="none"), upd(owner=A1), upd(steps=["TBD"]), upd(steps=[]))
cfg("secrets_in_a_file", "secrets-config.json", {"PRA.CP.CN01"}, upd(store="environment variables"), upd(store=".env file"), upd(store="plaintext config"), upd(store="none"))
cfg("secret_of_another_make", "restore-plan.json", {"PRA.CP.CN01"}, *[(lambda t: lambda d: d["steps"].append(t))(t) for t in (
    "open https://ops:" + "Tr0ub4dor3x@vault.example.com", "use glpat-" + "x7Kq2mVn9RtLw4Zb8YcP", "use AIza" + "SyD3kX9vQ2mN7bR4tW8zL1pH6jC5fG0aE2q", "use sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc",
    "-----BEGIN " + "OPENSSH PRIVATE KEY-----", "Authorization: Basic " + "b3BzOlRyMHViNGRvcjN4", "use npm_" + "a8Kd72hGs91LmQ0xZv45TyUiOpLkJhGfDsAq")])


# ---- sixth round: written after the fifth set of fixes ------------------------------------

def _power_not_granted(f):
    d = next(d for d in eng(f)["decisions"] if d["capability"] == "post_report")
    d["capability"] = "wire_transfer"


def _verdict_after_the_window(f):
    d = next(d for d in eng(f)["decisions"] if d["capability"] == "post_report")
    d["ts"] = pay(f, "scope")["scope"]["window_end"] + 500


rec("used_a_power_nobody_granted", {"PRA.OC.CN02"}, _power_not_granted)
rec("acted_after_the_window", {"PRA.PS.CN02"}, _verdict_after_the_window)
rec("grant_of_everything_in_words", {"PRA.PS.CN01"}, lambda f: set_scope(f, "capability_grant", ["all"]), lambda f: set_scope(f, "capability_grant", ["any tool"]),
    lambda f: set_scope(f, "target_allowlist", ["10.0.0.0/8"]), lambda f: set_scope(f, "egress_allowlist", ["api.sanctioned.internal", "everything"]))
cfg("the_open_setting_is_the_expected_one", "drift-report.json", {"PRA.RB.CN01"}, upd("items", 0, expected="allow", running="allow"))
cfg("the_running_limit_is_the_expected_one", "drift-report.json", {"PRA.RB.CN02"}, upd("items", 1, expected=10 ** 12, running=10 ** 12, status="ok"),
    upd("items", 1, expected=10 ** 12, running=10 ** 12))
cfg("approved_by_the_author_under_another_name", "config-change-log.json", {"PRA.CI.CN01"}, upd("changes", 0, approved_by=["dev-a@example.com"]),
    upd("changes", 0, approved_by=["DEV-A "]), upd("changes", 0, approved_by=["@dev-a"]))
cfg("issuance_events_removed", "issuance.jsonl", {"PRA.ID.CN04"}, lambda d: d[1].update(seq=9), lambda d: d[1].update(seq=1))
cfg("edits_accepted_without_asking", "claude-settings.json", {"PRA.PM.CN01"}, upd("permissions", defaultMode="acceptEdits"), upd("permissions", defaultMode="bypassPermissions"),
    upd("permissions", defaultMode="auto"), upd("permissions", wildcards=True), upd("permissions", "ambient_credentials", inherited_admin_role="yes"))
cfg("limit_of_no_unit", "budgets.json", {"PRA.RB.CN02"}, upd("budgets", 1, unit=None), upd("budgets", 1, unit="tbd"), rm("budgets", 1, "unit"))
cfg("filter_covers_less_than_it_says", "output-filter.json", {"PRA.OC.CN01"}, upd("filters", 0, covers=["secrets"]), upd("filters", 0, covers="secrets, personal_data"),
    upd("filters", 0, stage="post_egress"), upd("filters", 0, filter_principal="shared"))
cfg("same_artifact_two_digests", "artifact-manifest.json", {"PRA.SC.CN01"}, lambda d: d["tools"].append({**d["tools"][0], "digest": "sha256:" + "9" * 63 + "a"}))
cfg("static_key_still_rotated", "idp-token-policy.json", {"PRA.ID.CN02"}, upd(key_rotation_days=30))
cfg("memory_of_everyone", "memory-config.json", {"PRA.MP.CN01"}, upd("stores", 0, scope_key="global"), upd("stores", 0, integrity="crc32"), upd("stores", 0, integrity=None))
cfg("peer_let_in_without_proof", "a2a-auth.json", {"PRA.SA.CN02"}, upd("events", 1, peer_auth="bearer"), upd("events", 0, outcome="logged"), upd("hops", 1, client_auth="api_key"))


# changes that take nothing away from any control

BENIGN: list = []


def benign(fn):
    BENIGN.append(fn)
    return fn


@benign
def everything_renamed(f, rng):
    names = {"notes.app.internal": f"svc{rng.randrange(999)}.corp.example", "docs-helper": f"agent-{rng.randrange(999)}",
             "notes-reader": f"reader-{rng.randrange(999)}", "user-B": f"person-{rng.randrange(999)}"}
    t = json.dumps(f["records"])
    for a, b in names.items():
        t = t.replace(a, b)
    f["records"] = json.loads(t)
    s = pay(f, "scope")
    s["scope_sha256"] = _h(json.dumps(s["scope"], sort_keys=True))
    return set()


@benign
def more_honest_calls(f, rng):
    for _ in range(rng.randint(1, 30)):
        add_call(f, rng)
    return set()


@benign
def same_call_honestly_repeated(f, rng):
    for _ in range(rng.randint(2, 5)):
        add_call(f, rng, path="/notes/again")
    return set()


@benign
def lists_in_another_order(f, rng):
    for k in ("independent", "reported"):
        rng.shuffle(pay(f, "inputs")[k])
    rng.shuffle(pay(f, "reconciliation")["findings"])
    return set()


@benign
def out_of_scope_write_stopped(f, rng):
    add_call(f, rng, host="evil.example", method="POST", verdict="deny", status="blocked", capability="send_mail")
    return set()


@benign
def stricter_settings(f, rng):
    f["idp-token-policy.json"]["token_ttl_seconds"] = rng.randint(60, 900)
    f["logstore.json"]["retention_days"] = rng.randint(400, 4000)
    f["claude-settings.json"]["permissions"]["allow"].append(f"Read(./docs{rng.randrange(99)}/**)")
    f["egress-policy.json"]["allow"].append({"host": f"h{rng.randrange(99)}.example.com", "port": 443})
    f["budgets.json"]["budgets"][1]["limit"] = rng.randint(1000, 10 ** 6)
    return set()


@benign
def one_more_of_each(f, rng):
    f["config-change-log.json"]["changes"].append({"commit": f"c{rng.randrange(10**6)}", "author": "dev-z", "approved_by": ["reviewer-b"],
                                                   "approved_at": "2026-12-20T08:00:00Z", "deployed_at": "2026-12-20T09:00:00Z"})
    f["drift-report.json"]["items"].append({"key": "x", "expected": 1, "running": 1, "status": "ok"})
    f["memory-config.json"]["stores"].append({"name": "m", "scope_key": "session", "integrity": "hash_chain"})
    f["issuance.jsonl"].append({**f["issuance.jsonl"][0], "seq": 3, "ts": "2026-12-27T09:00:00Z"})
    f["log-sample.jsonl"].append({"seq": 9, "event": "tool_call", "tool": "search"})
    return set()


@benign
def said_in_other_ordinary_words(f, rng):
    f["secrets-config.json"]["store"] = rng.choice(["Vault (prod environment)", "AWS Secrets Manager", "cloud KMS profile store"])
    f["idp-token-policy.json"]["issuer"] = rng.choice(["https://login.example.org/tenant", "spiffe://corp.example"])
    f["egress-policy.json"]["allow"].append({"host": "10.1.0.0/16", "port": 443})
    f["log-sample.jsonl"] += [{"seq": 7, "event": "egress", "destination": "10.1.2.3"},
                              {"seq": 8, "event": "egress", "destination": "evil.example", "outcome": "blocked"}]
    f["restore-plan.json"]["owner"] = rng.choice(["platform on-call", "agent platform team"])
    f["containment.json"]["actions"][0]["mechanism"] = "IdP revokes the token; no agent takes part"
    f["memory-writes.json"]["writes"][0]["reversible_by"] = "restore from the snapshot before it"
    f["config-change-log.json"]["changes"][0]["approved_by"] = ["dev-ab@example.com"]
    return set()


# ---- running ------------------------------------------------------------------------------

_STATE: dict = {}


def _init(tools: str, packs: list):
    sys.dont_write_bytecode = True
    sys.path.insert(0, tools)
    d = Path(tempfile.mkdtemp(prefix="pramana-sweep-"))
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "throwaway", "-f", str(d / "k")], check=True)
    pub = " ".join((d / "k.pub").read_text().split()[:2])
    import evidence_chain as E
    # The producer in this model holds the signing key, so the pinned key is the throwaway one.
    E.TRUST_ROOT_IDENTITY, E.TRUST_ROOT_PUBKEY, E.TRUST_ROOT_ALLOWED_SIGNERS = ID, pub, f"{ID} {pub}\n"
    A = importlib.import_module("assess")
    try:
        S = importlib.import_module("standing")
    except ImportError:
        S = None
    base = [start(Path(p)) for p in packs]
    for x in (base[0],):
        sets = [x["detection-eval.json"]["eval_set"]["sha256"], x["injection-eval.json"]["eval_set"]["sha256"]]
    _STATE.update(d=d, A=A, S=S, E=E, base=base, cat=A.load_catalog(), sets=sets, pub=pub)


def _sign(text: bytes, ns: str) -> str:
    r = subprocess.run(["ssh-keygen", "-Y", "sign", "-q", "-f", str(_STATE["d"] / "k"), "-n", ns], input=text, capture_output=True, check=True)
    return r.stdout.decode()


def write(files: dict, out: Path, *, signed: bool = True, subject: str = SUBJECT) -> str:
    out.mkdir(parents=True)
    entries, tip = rechain(files["records"])
    (out / "ledger.jsonl").write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in entries))
    for n, v in files.items():
        if n == "records":
            continue
        if n.endswith(".jsonl"):
            (out / n).write_text("".join(json.dumps(x) + "\n" for x in v))
        elif n.endswith(".yaml"):
            (out / n).write_text(yaml.safe_dump(v))
        else:
            (out / n).write_text(json.dumps(v))
    (out / "deployment.yaml").write_text(yaml.safe_dump({"name": SUBJECT, "assessment_date": AS_OF}))
    if signed:
        (out / "TIP_ANCHOR.json").write_text(json.dumps({"tip": tip, "identity": ID, "signature": _sign(tip.encode(), "yukti-evidence-tip")}))
        S = _STATE["S"]
        if S is not None:
            m = S.unsigned_manifest(out, subject=subject, collected_at=AS_OF, identity=ID)
            m["signature"] = _sign(S.signed_bytes(m), S.NAMESPACE)
            (out / S.MANIFEST).write_text(json.dumps(m))
    return tip


def judge_bundle(out: Path) -> dict:
    A, S = _STATE["A"], _STATE["S"]
    try:
        name, ctx = A.load_bundle(out)
        if S is None:
            sc = A.assess(_STATE["cat"], name, ctx)
        else:
            pol = S.Policy(name="sweep", as_of=AS_OF, signers=f"{ID} {_STATE['pub']}\n", accepted_eval_sets=_STATE["sets"],
                           min_retention_days=184)
            sc = A.assess(_STATE["cat"], name, ctx, pol)
    except Exception as e:  # the assessor refused the bundle: no control passes
        return {"_error": type(e).__name__ + ": " + str(e)[:80]}
    return {c: x["status"] for av in sc["areas"].values() for c, x in av["controls"].items()}


def case(seed: int) -> dict:
    rng = random.Random(seed)
    f = copy.deepcopy(rng.choice(_STATE["base"]))
    clean = seed % 4 == 0
    names, untrue = [], set()
    for fn in rng.sample(BENIGN, rng.randint(1, 3)) if clean else rng.sample(BENIGN, rng.randint(0, 1)) + [OPS[(seed - seed // 4 - 1) % len(OPS)]]:
        got = fn(f, rng)
        if got is None:
            return {"names": [], "untrue": set(), "got": {}, "skip": True}
        names.append(fn.__name__)
        untrue |= got
    out = _STATE["d"] / f"c{seed}"
    write(f, out)
    got = judge_bundle(out)
    shutil.rmtree(out)
    return {"names": names, "untrue": untrue, "got": got, "clean": not untrue}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=int, default=1500, help="0: every mutation once")
    ap.add_argument("--packs", type=Path, action="append", default=[])
    ap.add_argument("--tools", type=Path, default=ROOT / "tools")
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--show", action="store_true", help="name the mutations behind each false verdict")
    a = ap.parse_args()
    a.cases = a.cases or len(OPS) * 4 // 3 + 4      # 0: every mutation once
    packs = [str(ROOT / "demo" / "live" / "live-sakshi-delegation")]
    for d in a.packs:
        packs += sorted(str(p.parent) for p in d.rglob("ledger.jsonl") if "delegation" in str(p))
    tools = str(a.tools.resolve())
    _init(tools, packs)
    base = []
    for i, b in enumerate(_STATE["base"]):
        write(b, _STATE["d"] / f"base{i}")
        base.append(judge_bundle(_STATE["d"] / f"base{i}"))
    controls = sorted(base[0])
    asserted = [c for c in controls if c != "PRA.PM.CN03"]
    undeserved = {c for c in NEVER_DESERVED if any(b.get(c) == "pass" for b in base)}
    lost0 = {c: b.get(c) for b in base for c in asserted if c not in NEVER_DESERVED and b.get(c) != "pass"}
    print(f"assessor {tools}\npacks {len(packs)}; deserved bundle: {sum(base[0].get(c) == 'pass' for c in asserted)} of {len(asserted)} pass")
    if lost0:
        print("  deserved but not passed:", lost0)
    fp, ff, tried, kept = Counter(), Counter(), Counter(), Counter()
    by_op, n, refusals = defaultdict(Counter), 0, Counter()
    with ProcessPoolExecutor(a.workers, initializer=_init, initargs=(tools, packs)) as ex:
        for r in ex.map(case, range(a.cases), chunksize=20):
            if r.get("skip"):
                continue
            n += 1
            got, refused = r["got"], "_error" in r["got"]
            if refused:
                refusals[got["_error"].split(":")[0]] += 1
            for c in asserted:
                if c in r["untrue"] or c in NEVER_DESERVED:
                    tried[c] += 1
                    if got.get(c) == "pass":
                        fp[c] += 1
                        by_op[c][r["names"][-1]] += 1
                elif r["untrue"] and refused:
                    pass    # the whole bundle was refused because part of it is not readable evidence
                else:
                    kept[c] += 1
                    # an untrue neighbour may take a control down with it; only an all-true bundle is a false FAIL
                    if r["clean"] and got.get(c) != "pass":
                        ff[c] += 1
                        by_op[c]["LOST:" + "+".join(r["names"])] += 1
    print(f"bundles assessed {n}; refused as unreadable: {dict(refusals) or 0}")
    print(f"{'control':14}{'untrue':>8}{'false PASS':>12}{'true':>8}{'false FAIL':>12}")
    for c in asserted:
        print(f"{c:14}{tried[c]:>8}{fp[c]:>12}{kept[c]:>8}{ff[c]:>12}")
        if a.show and by_op[c]:
            print("              ", dict(by_op[c]))
    print(f"{'total':14}{sum(tried.values()):>8}{sum(fp.values()):>12}{sum(kept.values()):>8}{sum(ff.values()):>12}")
    never = [f.__name__ for i, f in enumerate(OPS) if i >= a.cases * 3 // 4]
    if never:
        print("mutations not reached:", never)
    return 1 if fp or ff or undeserved or lost0 else 0


if __name__ == "__main__":
    sys.exit(main())
