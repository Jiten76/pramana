#!/usr/bin/env python3
"""
Declarative control checks for the Pramana assessor.

A rule is data in catalog/rules.yaml, not code. Each rule names the evidence file it
reads, binds a few values from it, and lists ordered steps. The first step whose
condition holds gives the result; if none holds, the rule's final result applies. One
small evaluator here runs every rule, so adding a machine check means writing a rule and
a test, not a new Python function.

The evaluator keeps the assessor's rules: deterministic, no LLM, no network, and no
eval of rule text. Absence is never a pass: a missing evidence file, an unknown
operator, an unknown constant or a malformed rule raises an error or gives a result the
rule states explicitly, never a silent pass.

Rule shape (see catalog/rules.yaml for real ones):

    PRA.ID.CN01:
      file: idp-token-policy.json        # the evidence file the rule reads
      absent: {status: not_achieved, reason: "..."}   # result when the file is missing
      let:                                # named values read from the file
        ctype: {field: credential_type, default: "", lower: true}
        shown: {field: credential_type, default: "", lower: true, or_value: none}
      extra:                              # optional extra result keys
        friction_offered: {when: <cond>, value: "...", when_status: [fail]}
      steps:
        - when: <cond>
          status: fail
          reason: "credential_type {ctype} ..."   # str.format over the bound values
      otherwise: {status: pass, reason: "..."}

A condition is one of:
    {all: [cond, ...]}   {any: [cond, ...]}   {not: cond}
    {var: name, <op>: operand}
with ops: is_null, not_null, is_true (operand true or false; is_true is identity
with True, so 1 does not count), eq, ne, in, not_in, gt, ge, lt, le,
startswith, is_int (operand true or false), has_key (the var's field is present in
the file, whatever its value).
An operand may be a literal, {var: name}, or {const: NAME} (a documented bound from
tools/checks.py, so a rule and a Python check share one number).
"""
from __future__ import annotations

from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - assess.py reports the missing dependency
    yaml = None

RULES_FILE = Path(__file__).resolve().parent.parent / "catalog" / "rules.yaml"

_MISSING = object()
_OPS = {"is_null", "not_null", "is_true", "eq", "ne", "in", "not_in", "gt", "ge", "lt", "le",
        "startswith", "is_int", "has_key"}
_LET_KEYS = {"field", "default", "lower", "or_value"}
_RULE_KEYS = {"file", "absent", "let", "extra", "steps", "otherwise", "evidence_type"}


class RuleError(ValueError):
    """A rule is malformed. Raised, never turned into a result."""


def load_rules(path: Path = RULES_FILE) -> dict:
    if yaml is None:
        raise RuleError("PyYAML is required to load rules")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    rules = data.get("rules") or {}
    for cid, rule in rules.items():
        validate_rule(cid, rule)
    return rules


_STATUSES = {"pass", "fail", "not_achieved", "not_assessed"}


def _need_result(cid: str, where: str, r, allowed=frozenset({"status", "reason"})) -> None:
    if not isinstance(r, dict) or not isinstance(r.get("status"), str) or not isinstance(r.get("reason"), str):
        raise RuleError(f"{cid}: {where} needs a status and a reason")
    if r["status"] not in _STATUSES:
        raise RuleError(f"{cid}: {where} status {r['status']!r} is not one of {sorted(_STATUSES)}")
    if set(r) - allowed:
        raise RuleError(f"{cid}: {where} has unknown key(s) {sorted(map(str, set(r) - allowed))}")


def _cond_vars(cond) -> set:
    if "all" in cond or "any" in cond:
        return set().union(*(_cond_vars(c) for c in next(iter(cond.values()))))
    if "not" in cond:
        return _cond_vars(cond["not"])
    out = {cond["var"]}
    for v in cond.values():
        if isinstance(v, dict) and set(v) == {"var"}:
            out.add(v["var"])
    return out


def _check_cond(cid: str, cond) -> None:
    if not isinstance(cond, dict) or not cond:
        raise RuleError(f"{cid}: a condition must be a non-empty mapping")
    if set(cond) == {"all"} or set(cond) == {"any"}:
        items = next(iter(cond.values()))
        if not isinstance(items, list) or not items:
            raise RuleError(f"{cid}: all/any needs a non-empty list")
        for c in items:
            _check_cond(cid, c)
        return
    if set(cond) == {"not"}:
        _check_cond(cid, cond["not"])
        return
    if "var" not in cond:
        raise RuleError(f"{cid}: a leaf condition needs a var: {cond}")
    ops = set(cond) - {"var"}
    if len(ops) != 1 or not ops <= _OPS:
        raise RuleError(f"{cid}: a leaf condition needs exactly one known operator, got {sorted(ops)}")


def validate_rule(cid: str, rule) -> None:
    if not isinstance(rule, dict):
        raise RuleError(f"{cid}: rule must be a mapping")
    unknown = set(rule) - _RULE_KEYS
    if unknown:
        raise RuleError(f"{cid}: unknown rule key(s) {sorted(unknown)}")
    if not isinstance(rule.get("file"), str) or not rule["file"]:
        raise RuleError(f"{cid}: rule needs the evidence file it reads")
    _need_result(cid, "absent", rule.get("absent"))
    _need_result(cid, "otherwise", rule.get("otherwise"))
    for name, spec in (rule.get("let") or {}).items():
        if not isinstance(spec, dict) or "field" not in spec or set(spec) - _LET_KEYS:
            raise RuleError(f"{cid}: let {name} needs a field and only {sorted(_LET_KEYS)}")
    steps = rule.get("steps")
    if not isinstance(steps, list) or not steps:
        raise RuleError(f"{cid}: rule needs at least one step")
    for i, step in enumerate(steps):
        _need_result(cid, f"step {i}", step, frozenset({"when", "status", "reason"}))
        _check_cond(cid, step.get("when"))
    for key, ex in (rule.get("extra") or {}).items():
        if not isinstance(ex, dict) or not isinstance(ex.get("value"), str):
            raise RuleError(f"{cid}: extra {key} needs a value")
        # Exact keys only. YAML 1.1 reads a bare `on`/`off`/`yes` key as a boolean, so a
        # typo or such a key would otherwise be dropped silently.
        if set(ex) - {"when", "value", "when_status"}:
            raise RuleError(f"{cid}: extra {key} has unknown key(s) {sorted(map(str, set(ex) - {'when', 'value', 'when_status'}))}")
        if "when_status" in ex and not isinstance(ex["when_status"], list):
            raise RuleError(f"{cid}: extra {key} when_status must be a list of statuses")
        _check_cond(cid, ex.get("when"))
    conds = [st["when"] for st in steps] + [ex["when"] for ex in (rule.get("extra") or {}).values()]
    unbound = set().union(*(_cond_vars(c) for c in conds)) - set(rule.get("let") or {})
    if unbound:
        raise RuleError(f"{cid}: condition uses unbound var(s) {sorted(unbound)}")


def _bind(doc: dict, let: dict) -> dict:
    out = {}
    for name, spec in let.items():
        v = doc.get(spec["field"], spec.get("default"))
        if spec.get("lower"):
            v = str(v).lower()
        if "or_value" in spec and not v:
            v = spec["or_value"]
        out[name] = v
    return out


def _operand(x, env: dict, consts: dict):
    if isinstance(x, dict) and set(x) == {"var"}:
        return env[x["var"]]
    if isinstance(x, dict) and set(x) == {"const"}:
        if x["const"] not in consts:
            raise RuleError(f"unknown constant {x['const']}")
        return consts[x["const"]]
    return x


def _holds(cond: dict, env: dict, doc: dict, consts: dict, fields: dict) -> bool:
    if "all" in cond:
        return all(_holds(c, env, doc, consts, fields) for c in cond["all"])
    if "any" in cond:
        return any(_holds(c, env, doc, consts, fields) for c in cond["any"])
    if "not" in cond:
        return not _holds(cond["not"], env, doc, consts, fields)
    name = cond["var"]
    (op, raw), = ((k, v) for k, v in cond.items() if k != "var")
    if op == "has_key":
        return (fields[name] in doc) is bool(raw)
    v = env[name]
    arg = _operand(raw, env, consts)
    if op == "is_null":
        return (v is None) is bool(arg)
    if op == "not_null":
        return (v is not None) is bool(arg)
    if op == "is_true":
        return (v is True) is bool(arg)
    if op == "is_int":
        return isinstance(v, int) is bool(arg)
    if op == "eq":
        return v == arg
    if op == "ne":
        return v != arg
    if op == "in":
        return v in arg
    if op == "not_in":
        return v not in arg
    if op == "startswith":
        return isinstance(v, str) and v.startswith(arg)
    if op == "gt":
        return v > arg
    if op == "ge":
        return v >= arg
    if op == "lt":
        return v < arg
    if op == "le":
        return v <= arg
    raise RuleError(f"unknown operator {op}")  # unreachable after validate_rule


def evaluate(rule: dict, ctx, consts: dict) -> dict:
    """Run one rule against a bundle context. Returns the same result dict shape the
    Python checks return: status, reason, and any extra keys."""
    doc = ctx.file(rule["file"])
    if doc is None:
        res = {"status": rule["absent"]["status"], "reason": rule["absent"]["reason"]}
    else:
        let = rule.get("let") or {}
        env = _bind(doc, let)
        fields = {n: spec["field"] for n, spec in let.items()}
        fmt = {**consts, **env}
        chosen = rule["otherwise"]
        for step in rule["steps"]:
            if _holds(step["when"], env, doc, consts, fields):
                chosen = step
                break
        res = {"status": chosen["status"], "reason": chosen["reason"].format(**fmt)}
        for key, ex in (rule.get("extra") or {}).items():
            if res["status"] in ex.get("when_status", [res["status"]]) and _holds(ex["when"], env, doc, consts, fields):
                res[key] = ex["value"].format(**fmt)
    if rule.get("evidence_type"):
        res["evidence_type"] = rule["evidence_type"]
    return res
