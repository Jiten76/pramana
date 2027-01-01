#!/usr/bin/env python3
"""
Tests for the declarative rule layer (tools/rules.py, catalog/rules.yaml).

The two identity checks PRA.ID.CN01 and PRA.ID.CN02 moved from Python to rules. These
tests hold the rules to the old behaviour exactly: the same status, reason and extra keys
as the reference Python (tests/reference_checks.py) on every demo bundle and on a sweep of
edge-case inputs, including the type tricks a deployment could use (a string TTL, 1 in
place of true, a missing key, a null principal). They also prove a malformed rule is
refused rather than run.

Runs under pytest (`python3 -m pytest tests/`) or standalone
(`python3 tests/test_rules.py`).
"""
from __future__ import annotations

import copy
import itertools
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))

import assess as A            # noqa: E402
import checks as C            # noqa: E402
import reference_checks as R  # noqa: E402
import rules as RL            # noqa: E402

AD = date(2026, 11, 23)
PAIRS = [("PRA.ID.CN01", R.check_id_01), ("PRA.ID.CN02", R.check_id_02)]


def ctx(files):
    return A.Context(files, AD)


def _policies():
    """Edge-case IdP token policies: every combination of awkward values."""
    ctypes = [None, "", "oidc", "SPIFFE", "jwt-svid", "static_api_key", "API_KEY", "basic", "saml", 7]
    ttls = [None, 0, 3600, 86400, 86401, "3600", True, 3.5]
    maxes = [None, 3600, 86400, 999999, "86400", False]
    shared = ["<absent>", None, True, False, 1, "yes"]
    principals = ["<absent>", None, "", "agent-7", "Shared", "*", "static:k1", "STATIC:x", "anonymous"]
    rot = ["<absent>", None, 30, 0]
    static_p = ["<absent>", None, True, False, 1]
    for ct, ttl, mx, sh, pr, ro, sp in itertools.product(ctypes, ttls, maxes, shared, principals, rot, static_p):
        p = {} if sh == "yes" else {"issuer": "https://idp.example.com"}
        for key, val in (("credential_type", ct), ("token_ttl_seconds", ttl), ("max_ttl_seconds", mx),
                         ("shared_principal", sh), ("principal", pr), ("key_rotation_days", ro),
                         ("static_keys_as_principal", sp)):
            if val != "<absent>" and not (key in ("credential_type", "token_ttl_seconds", "max_ttl_seconds")
                                          and val is None and ct == "oidc"):
                p[key] = val
        yield p


def test_rules_load_and_validate():
    rules = RL.load_rules()
    stage3 = {"PRA.SA.CN01", "PRA.SA.CN02", "PRA.RB.CN01", "PRA.RB.CN02", "PRA.BB.CN01",
              "PRA.BB.CN02", "PRA.AD.CN01", "PRA.RSP.CN01", "PRA.IV.CN01", "PRA.OC.CN01",
              "PRA.CI.CN01", "PRA.CI.CN02", "PRA.REC.CN01", "PRA.MP.CN01", "PRA.MP.CN02"}
    assert set(rules) == {"PRA.ID.CN01", "PRA.ID.CN02"} | stage3


def test_rule_backed_checks_are_registered():
    for cid, _ in PAIRS:
        assert C.CHECKS[cid].__name__.startswith("rule_"), cid


def test_rules_match_the_reference_on_every_demo_bundle():
    bundles = sorted(p for p in (ROOT / "demo" / "bundles").iterdir() if p.is_dir())
    bundles.append(ROOT / "demo" / "live" / "live-sakshi-notes")
    for b in bundles:
        _, c = A.load_bundle(b)
        for cid, ref in PAIRS:
            assert C.CHECKS[cid](c) == ref(c), (b.name, cid)


def test_rules_match_the_reference_on_an_edge_case_sweep():
    n = 0
    for p in _policies():
        c = ctx({"idp-token-policy.json": p})
        for cid, ref in PAIRS:
            want = ref(c)
            assert C.CHECKS[cid](c) == want, (cid, p, C.CHECKS[cid](c), want)
            n += 1
    assert n > 1_000_000, n


def test_absent_evidence_is_never_a_pass():
    for cid, _ in PAIRS:
        assert C.CHECKS[cid](ctx({}))["status"] == "not_achieved"


def test_only_a_plain_no_rules_out_sharing():
    base = {"credential_type": "oidc", "token_ttl_seconds": 600, "max_ttl_seconds": 900,
            "principal": "agent-7"}
    r = C.CHECKS["PRA.ID.CN01"](ctx({"idp-token-policy.json": {**base, "shared_principal": 1}}))
    assert r == R.check_id_01(ctx({"idp-token-policy.json": {**base, "shared_principal": 1}}))
    assert r["status"] == "fail"   # it passed until 2026-12-30: only a literal true counted as sharing


def _good_rule():
    return copy.deepcopy(RL.load_rules()["PRA.ID.CN02"])


def _refused(rule) -> bool:
    try:
        RL.validate_rule("X", rule)
    except RL.RuleError:
        return True
    return False


def test_a_malformed_rule_is_refused():
    r = _good_rule()
    r["steps"][0]["when"] = {"var": "ctype", "matches": "x"}           # unknown operator
    assert _refused(r)
    r = _good_rule()
    r["steps"][0]["when"] = {"var": "nope", "eq": 1}                   # unbound var
    assert _refused(r)
    r = _good_rule()
    del r["absent"]                                                     # no result for a missing file
    assert _refused(r)
    r = _good_rule()
    r["otherwise"] = {"status": "pass"}                                 # result with no reason
    assert _refused(r)
    r = _good_rule()
    r["script"] = "anything"                                            # unknown key
    assert _refused(r)
    r = _good_rule()
    r["steps"] = []                                                     # no steps
    assert _refused(r)
    r = _good_rule()
    r["steps"][0]["when"] = {"var": "ctype", "eq": 1, "ne": 2}          # two operators in one leaf
    assert _refused(r)
    r = _good_rule()
    r["extra"]["friction_offered"][True] = ["fail"]                    # what YAML makes of a bare `on:` key
    assert _refused(r)
    r = _good_rule()
    r["steps"][0]["stauts"] = "pass"                                    # typo beside a step
    assert _refused(r)
    r = _good_rule()
    r["otherwise"]["status"] = "passed"                                 # not a real status
    assert _refused(r)
    assert not _refused(_good_rule())


def test_an_unknown_constant_raises_instead_of_passing():
    r = _good_rule()
    r["steps"][1]["when"] = {"var": "ctype", "in": {"const": "NOT_A_BOUND"}}
    RL.validate_rule("X", r)
    c = ctx({"idp-token-policy.json": {"credential_type": "oidc"}})
    try:
        RL.evaluate(r, c, C.RULE_CONSTANTS)
    except RL.RuleError:
        return
    raise AssertionError("an unknown constant was evaluated")


def test_a_template_cannot_reach_attributes():
    r = _good_rule()
    r["otherwise"]["reason"] = "{ctype.__class__}"
    assert _refused(r)
    r = _good_rule()
    r["otherwise"]["reason"] = "{ctype[0]}"
    assert _refused(r)


def test_rule_text_is_never_executed():
    r = _good_rule()
    r["otherwise"] = {"status": "pass", "reason": "{__import__}"}
    c = ctx({"idp-token-policy.json": {"credential_type": "oidc"}})
    try:
        RL.evaluate(r, c, C.RULE_CONSTANTS)
    except KeyError:
        return   # str.format looks names up in the bound values only; nothing is evaluated
    raise AssertionError("a reason template reached outside the bound values")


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
