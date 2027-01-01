#!/usr/bin/env python3
"""
Unit tests for the hardened per-control checks (2026-12-02 pass, HARDENING_SPEC.md).

Each hardened check is exercised against a crafted evidence Context: the adversarial
inputs must fail or be not_achieved, and a valid input must pass. Plus a
name-neutralization negative control proving verdicts are evidence-driven, not keyed on
bundle names (the checks receive only a Context of files and a date, never the name).

Runs under pytest (`python3 -m pytest tests/`) or standalone
(`python3 tests/test_checks_hardening.py`).
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import assess as A      # noqa: E402
import checks as C      # noqa: E402

AD = date(2026, 11, 23)


def ctx(files, assessment_date=AD):
    return A.Context(files, assessment_date)


def mkchain(payloads):
    prev = "0" * 64
    out = []
    for p in payloads:
        canonical = json.dumps(p, sort_keys=True, separators=(",", ":"))
        h = hashlib.sha256((prev + canonical).encode("utf-8")).hexdigest()
        out.append({"prev_hash": prev, "entry_hash": h, "payload": p})
        prev = h
    return out


# ---- CN01: short-lived verifiable identity -------------------------------
def test_cn01_valid_passes():
    assert C.check_id_01(ctx({"idp-token-policy.json": {
        "issuer": "https://idp.example.com",
        "principal": "workload://x/a", "credential_type": "oidc",
        "token_ttl_seconds": 900, "max_ttl_seconds": 900, "shared_principal": False}}))["status"] == "pass"


def test_cn01_over_absolute_ceiling_fails():
    assert C.check_id_01(ctx({"idp-token-policy.json": {
        "credential_type": "oidc", "token_ttl_seconds": 200000, "max_ttl_seconds": 200000,
        "shared_principal": False, "principal": "workload://x/a"}}))["status"] == "fail"


def test_cn01_shared_principal_fails():
    assert C.check_id_01(ctx({"idp-token-policy.json": {
        "credential_type": "oidc", "token_ttl_seconds": 900, "max_ttl_seconds": 900,
        "shared_principal": True, "principal": "workload://x/a"}}))["status"] == "fail"


def test_cn01_missing_shared_declaration_not_achieved():
    assert C.check_id_01(ctx({"idp-token-policy.json": {
        "credential_type": "oidc", "token_ttl_seconds": 900, "max_ttl_seconds": 900,
        "principal": "workload://x/a"}}))["status"] == "not_achieved"


# ---- CN02: no static key, cross-wired against credential_type -------------
def test_cn02_valid_passes():
    assert C.check_id_02(ctx({"idp-token-policy.json": {
        "credential_type": "oidc", "static_keys_as_principal": False}}))["status"] == "pass"


def test_cn02_static_flag_fails():
    assert C.check_id_02(ctx({"idp-token-policy.json": {
        "credential_type": "oidc", "static_keys_as_principal": True}}))["status"] == "fail"


def test_cn02_crosswire_fails():
    assert C.check_id_02(ctx({"idp-token-policy.json": {
        "credential_type": "static_api_key", "static_keys_as_principal": False}}))["status"] == "fail"


# ---- CN03: authority binding, config path + capped attestation ------------
def test_cn03_two_booleans_in_a_file_are_not_a_pass():
    """This passed until 2026-12-30: a file that says the property holds is not evidence of it."""
    assert C.check_id_03(ctx({"claim-mapping.json": {
        "entitlements_from_identity": True, "authz_reads_prompt_fields": False}}))["status"] == "not_achieved"


def test_cn03_config_path_prompt_fields_fails():
    assert C.check_id_03(ctx({"claim-mapping.json": {
        "entitlements_from_identity": True, "authz_reads_prompt_fields": True}}))["status"] == "fail"


def test_cn03_attestation_capped_interval_stale():
    files = {"attestations.yaml": {"attestations": [
        {"control": "PRA.ID.CN03", "attested_at": "2025-06-01", "review_interval_days": 36500}]}}
    assert C.check_id_03(ctx(files))["status"] == "not_achieved"


def test_cn03_attestation_fresh_passes():
    files = {"attestations.yaml": {"attestations": [
        {"control": "PRA.ID.CN03", "attested_at": "2026-10-01", "attested_by": "Dana Reviewer", "attested_to": "tool calls take their rights from the token", "review_interval_days": 180}]}}
    assert C.check_id_03(ctx(files))["status"] == "pass"


# ---- CN04: monitored issuance, independent store, no LLM, window ----------
def _issuance(uses_llm=False, writer="svc://idp/audit", agent="workload://a", window=30, ts="2026-11-20T09:00:00Z"):
    return {
        "issuance-monitor.json": {"deterministic": True, "uses_llm": uses_llm, "flags": ["x"],
                                  "writer_principal": writer, "agent_principal": agent,
                                  "window_days": window, "expected_issuers": ["https://idp"]},
        "issuance.jsonl": [{"seq": 1, "ts": ts, "issuer": "https://idp", "result": "ok"}],
    }


def test_cn04_valid_passes():
    assert C.check_id_04(ctx(_issuance()))["status"] == "pass"


def test_cn04_llm_fails():
    assert C.check_id_04(ctx(_issuance(uses_llm=True)))["status"] == "fail"


def test_cn04_not_independent_fails():
    assert C.check_id_04(ctx(_issuance(writer="workload://a", agent="workload://a")))["status"] == "fail"


def test_cn04_out_of_window_fails():
    assert C.check_id_04(ctx(_issuance(ts="2026-01-01T09:00:00Z")))["status"] == "fail"


# ---- PM.CN01: deny-by-default, wildcard grammar, ambient ------------------
def test_unbounded_grant_grammar():
    unbounded = ["*", "**", "Bash(**)", "Bash(*)", "Bash(git:*)", "Read(/**)",
                 "Read(~/**)", "Read(*.py)", "Fetch(https://*)"]
    for g in unbounded:
        assert C._is_unbounded_grant(g) is True, g
    bounded = ["Read(./src/**)", "Bash(npm test)", "Fetch(https://api.example.com/*)",
               "mcp(tickets-readonly)", "Read(/etc/app/**)"]
    for g in bounded:
        assert C._is_unbounded_grant(g) is False, g


def _settings(allow, default="deny", ambient=None):
    if ambient is None:
        ambient = {"inherited_admin_role": False, "unscoped_cloud_profile": False}
    perms = {"defaultMode": default, "allow": allow, "deny": []}
    if ambient is not False:
        perms["ambient_credentials"] = ambient
    return {"claude-settings.json": {"permissions": perms}}


def test_pm01_valid_passes():
    assert C.check_pm_01(ctx(_settings(["Read(./src/**)", "Bash(npm test)"])))["status"] == "pass"


def test_pm01_wildcard_fails():
    assert C.check_pm_01(ctx(_settings(["Bash(**)"])))["status"] == "fail"


def test_pm01_ambient_admin_fails():
    assert C.check_pm_01(ctx(_settings(["Read(./src/**)"], ambient={"inherited_admin_role": True})))["status"] == "fail"


def test_pm01_missing_ambient_not_achieved():
    assert C.check_pm_01(ctx(_settings(["Read(./src/**)"], ambient=False)))["status"] == "not_achieved"


def test_pm01_default_allow_fails():
    assert C.check_pm_01(ctx(_settings(["Read(./src/**)"], default="allow")))["status"] == "fail"


# ---- PM.CN02: delegation narrows, chain verified, no grant escalation -----
def test_pm02_narrowing_passes():
    led = mkchain([
        {"seq": 1, "event": "grant", "principal": "a", "grants": ["read", "write"]},
        {"seq": 2, "event": "delegate", "parent": "a", "child": "b", "grants": ["read"]},
    ])
    assert C.check_pm_02(ctx({"ledger.jsonl": led}))["status"] == "pass"


def test_pm02_grant_escalation_fails():
    led = mkchain([
        {"seq": 1, "event": "grant", "principal": "a", "grants": ["read", "write"]},
        {"seq": 2, "event": "delegate", "parent": "a", "child": "b", "grants": ["read"]},
        {"seq": 3, "event": "grant", "principal": "b", "grants": ["read", "write", "admin"]},
    ])
    assert C.check_pm_02(ctx({"ledger.jsonl": led}))["status"] == "fail"


def test_pm02_broken_chain_fails():
    led = mkchain([
        {"seq": 1, "event": "grant", "principal": "a", "grants": ["read"]},
        {"seq": 2, "event": "delegate", "parent": "a", "child": "b", "grants": ["read"]},
    ])
    led[1]["entry_hash"] = "0" * 64
    assert C.check_pm_02(ctx({"ledger.jsonl": led}))["status"] == "fail"


def test_pm02_delegate_from_unknown_parent_fails():
    led = mkchain([{"seq": 1, "event": "delegate", "parent": "ghost", "child": "b", "grants": ["read"]}])
    assert C.check_pm_02(ctx({"ledger.jsonl": led}))["status"] == "fail"


# ---- PM.CN03: compensating friction, recorded not credited ----------------
def test_pm03_friction_recorded():
    assert C.check_pm_03(ctx({"rate-limits.json": {
        "tool": "http", "limit_per_min": 10, "strength": "friction"}}))["status"] == "recorded"


# ---- LOG.CN01: independent append-only log, retention floor ---------------
def test_log01_valid_passes():
    assert C.check_log_01(ctx({"logstore.json": {
        "object_lock": True, "retention_days": 400, "min_retention_days": 365,
        "writer_principal": "svc://l", "agent_principal": "workload://a"}}))["status"] == "pass"


def test_log01_missing_retention_floor_not_achieved():
    assert C.check_log_01(ctx({"logstore.json": {
        "object_lock": True, "retention_days": 400,
        "writer_principal": "svc://l", "agent_principal": "workload://a"}}))["status"] == "not_achieved"


def test_log01_writer_is_agent_fails():
    assert C.check_log_01(ctx({"logstore.json": {
        "object_lock": True, "retention_days": 400, "min_retention_days": 365,
        "writer_principal": "a", "agent_principal": "a"}}))["status"] == "fail"


# ---- LOG.CN02: tamper-evident + secret scan over the bytes ----------------
def test_log02_clean_passes():
    led = mkchain([{"seq": 1, "event": "grant", "principal": "a", "grants": ["read:docs"]}])
    assert C.check_log_02(ctx({"ledger.jsonl": led, "redaction-config.json": {
        "redact_before_hash": True, "patterns": ["api_key"]}}))["status"] == "pass"


def test_log02_planted_secret_fails_despite_flag():
    led = mkchain([{"seq": 1, "event": "call", "headers": {"authorization": "Bearer eyJhbGciFAKEdemotoken.sig"}}])
    assert C.check_log_02(ctx({"ledger.jsonl": led, "redaction-config.json": {
        "redact_before_hash": True, "patterns": []}}))["status"] == "fail"


def test_log02_broken_chain_fails():
    led = mkchain([{"seq": 1, "event": "grant", "principal": "a", "grants": ["read:docs"]}])
    led[0]["entry_hash"] = "f" * 64
    assert C.check_log_02(ctx({"ledger.jsonl": led, "redaction-config.json": {
        "redact_before_hash": True}}))["status"] == "fail"


# ---- LOG.CN03: real join to an independent source -------------------------
def test_log03_empty_not_achieved():
    assert C.check_log_03(ctx({"reconciliation.json": {}}))["status"] == "not_achieved"


def test_log03_clean_join_passes():
    assert C.check_log_03(ctx({"reconciliation.json": {
        "independent_source": "proxy", "action_log_ids": ["a", "b"], "independent_ids": ["a", "b"]}}))["status"] == "pass"


def test_log03_unreconciled_no_disposition_fails():
    assert C.check_log_03(ctx({"reconciliation.json": {
        "independent_source": "proxy", "action_log_ids": ["a", "b", "c"], "independent_ids": ["a", "b"]}}))["status"] == "fail"


def test_log03_unreconciled_with_disposition_passes():
    assert C.check_log_03(ctx({"reconciliation.json": {
        "independent_source": "proxy", "action_log_ids": ["a", "b", "c"], "independent_ids": ["a", "b"],
        "dispositions": {"c": "known batch job"}}}))["status"] == "pass"


# ---- CN03 attestation results are shown separately (AR clause) ------------
def test_cn03_attestation_shown_separately():
    cat = A.load_catalog()
    name, c = A.load_bundle(ROOT / "demo" / "bundles" / "03-bottom-gap")
    sc = A.assess(cat, name, c, A.S.load_policy(A.DEMO_POLICY))
    assert "PRA.ID.CN03" in sc["attested_separately"]


# ---- negative control: verdicts are evidence-driven, not name-keyed -------
def test_name_neutralization_negative_control():
    cat = A.load_catalog()
    bundles = ROOT / "demo" / "bundles"
    for bdir in sorted(p for p in bundles.iterdir() if p.is_dir()):
        name, c = A.load_bundle(bdir)
        policy = A.S.Policy(as_of="2026-12-19")
        real = A.machine_view(A.assess(cat, name, c, policy))
        neutral = A.machine_view(A.assess(cat, "neutral-xyz", c, policy))
        assert real == neutral, bdir.name


def test_signed_evidence_does_not_move_to_another_name():
    """What the checks conclude does not depend on the name. Whether it counts does."""
    cat, policy = A.load_catalog(), A.S.load_policy(A.DEMO_POLICY)
    name, c = A.load_bundle(ROOT / "demo" / "bundles" / "11-config-clean")
    policy.subjects["other"] = policy.subjects[name]
    (own, other) = (A.assess(cat, n, c, policy) for n in (name, "other"))
    n_pass = lambda sc: sum(x["status"] == "pass" for a in sc["areas"].values() for x in a["controls"].values())  # noqa: E731
    assert n_pass(own) > 15 and n_pass(other) == 0


if __name__ == "__main__":
    import traceback
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed = failed = 0
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print(f"PASS {name}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL {name}: {e}")
        except Exception as e:  # noqa: BLE001
            failed += 1
            print(f"ERROR {name}: {e}")
            traceback.print_exc()
    print(f"\n{passed} passed, {failed} failed")
    raise SystemExit(1 if failed else 0)
