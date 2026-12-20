#!/usr/bin/env python3
"""
Declarative control checks for the Pramana assessor.

A rule is data in catalog/rules.yaml, not code. Each rule names the evidence file it
reads, binds a few values from it, and lists ordered steps. The first step whose
condition holds gives the result; if none holds, the rule's final result applies. One
small evaluator here runs every rule, so adding a machine check means writing a rule and
a test, not a new Python function.

The evaluator keeps the assessor's rules: deterministic, no LLM, no network, and no
eval of rule text. Absence is never a pass: a missing evidence file gives the rule's
stated `absent` result, and a malformed rule (unknown key, unknown operator, a value used
before it is bound, a condition in the wrong place) is refused before it runs. Evidence
whose values have an unexpected type fails closed with a stated reason.

Rule shape (see catalog/rules.yaml for real ones):

    PRA.EX.CN01:
      file: egress-policy.json          # the evidence file the rule reads
      also: {store: logstore.json}      # optional second file, read with `from: store`
      absent: {status: not_assessed, reason: "..."}   # result when `file` is missing
      let:                               # named values, bound in order
        ctype: {field: credential_type, default: "", lower: true}
        shown: {field: credential_type, default: "", lower: true, or_value: none}
        mode:  {field: peer.mode}                       # dotted path
        writer: {field: writer_principal, from: store}  # from the `also` file
        paths: {field: paths, default: []}
        n_bad: {count: paths, where: <item condition>}  # how many items match
        bad:   {collect: paths, where: <item condition>, pick: name}  # which ones
      extra:                             # optional extra result keys
        friction_offered: {when: <cond>, value: "...", when_status: [fail]}
      steps:
        - when: <cond>
          status: fail
          reason: "credential_type {shown} ..."   # str.format over the bound values
      otherwise: {status: pass, reason: "..."}

A condition is one of:
    {all: [cond, ...]}   {any: [cond, ...]}   {not: cond}
    {var: name, <op>: operand}      a bound value
    {item: path, <op>: operand}     a field of the current list item (only inside `where`)
An operand is a literal, {var: name}, {const: NAME} (a documented bound from
tools/checks.py, so a rule and a Python check share one number) or, inside `where`,
{item: path}.

Operators:
    is_null, not_null, is_true (identity with True, so 1 does not count), is_int, is_num,
    is_date, is_list (operand true or false)
    has_key (the field is present, whatever its value; operand true or false)
    eq, ne, in, not_in, gt, ge, lt, le, startswith, endswith
    contains (a list or string holds the operand), subset_of, superset_of (list vs list)
    age_days_gt (an ISO date older than N days before the bundle's assessment_date; a date
        after the assessment_date is refused, so a future date never reads as fresh)
    same_name (two names equal after trimming and case-folding)
    contains_name (a list holds a name equal to the operand after trimming and case-folding)
    unset (missing, blank after trimming, or a placeholder such as TBD)
    after_assessment (an ISO date later than the bundle's assessment_date)
    any_blank (a list holds an entry that is missing, blank after trimming, or a placeholder;
        a value that is not a list counts as blank)
    open_host (an allowlist host that is not a bounded destination: missing, blank, a
        wildcard in any spelling (* anywhere, or a leading-dot suffix such as .com), or an
        address range with prefix length 0)
    covers_all_addresses (a list of hosts whose address ranges together cover every IPv4
        or every IPv6 address, such as 0.0.0.0/1 plus 128.0.0.0/1)
"""
from __future__ import annotations

import ipaddress
import string
from datetime import date
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - assess.py reports the missing dependency
    yaml = None

RULES_FILE = Path(__file__).resolve().parent.parent / "catalog" / "rules.yaml"

_MISSING = object()
_OPS = {"is_null", "not_null", "is_true", "is_int", "is_num", "is_date", "is_list", "has_key",
        "eq", "ne", "in", "not_in", "gt", "ge", "lt", "le", "startswith", "endswith",
        "contains", "subset_of", "superset_of", "age_days_gt", "same_name", "contains_name",
        "unset", "any_blank", "open_host", "covers_all_addresses", "after_assessment"}

#: Values that stand in for a missing answer. Compared after trimming and case-folding.
PLACEHOLDERS = frozenset({"tbd", "tba", "todo", "fixme", "n/a", "na", "none", "null", "nil",
                          "unknown", "placeholder", "changeme", "xxx", "-", "?", "..."})
_FIELD_KEYS = {"field", "from", "default", "lower", "or_value"}
_COUNT_KEYS = {"count", "where"}
_COLLECT_KEYS = {"collect", "where", "pick"}
_RULE_KEYS = {"file", "also", "absent", "let", "extra", "steps", "otherwise", "evidence_type"}
_STATUSES = {"pass", "fail", "not_achieved", "not_assessed"}


class RuleError(ValueError):
    """A rule is malformed. Raised, never turned into a result."""


class EvidenceRejected(ValueError):
    """An evidence value is well-formed but cannot be trusted (a date after the
    assessment). The rule fails closed with this reason."""


def norm_name(v) -> str:
    """A name compared the way a reader would: trimmed and case-folded."""
    return str(v).strip().casefold()


def is_unset(v) -> bool:
    """Missing, blank after trimming, or a placeholder. A non-string value (a number,
    a list) is not unset; its type is judged by the rule that reads it."""
    return v is None or (isinstance(v, str) and (not v.strip() or norm_name(v) in PLACEHOLDERS))


def _network(host: str):
    try:
        return ipaddress.ip_network(host.strip(), strict=False)
    except ValueError:
        return None


def is_open_host(v) -> bool:
    """True for an allowlist host that does not name a bounded destination."""
    if not isinstance(v, str) or not v.strip():
        return True
    h = v.strip()
    if "*" in h or h.startswith("."):
        return True
    net = _network(h)
    return net is not None and net.prefixlen == 0


def covers_all_addresses(hosts) -> bool:
    """True if the address ranges among ``hosts`` together cover a whole address family."""
    nets = [n for n in (_network(h) for h in hosts if isinstance(h, str)) if n is not None]
    for version, everything in ((4, ipaddress.ip_network("0.0.0.0/0")), (6, ipaddress.ip_network("::/0"))):
        fam = [n for n in nets if n.version == version]
        if fam and everything in list(ipaddress.collapse_addresses(fam)):
            return True
    return False


def load_rules(path: Path = RULES_FILE) -> dict:
    if yaml is None:
        raise RuleError("PyYAML is required to load rules")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    rules = data.get("rules") or {}
    for cid, rule in rules.items():
        validate_rule(cid, rule)
    return rules


# ---- validation -------------------------------------------------------------

def _keys(d) -> list:
    return sorted(map(str, d))


def _need_result(cid: str, where: str, r, allowed=frozenset({"status", "reason"})) -> None:
    if not isinstance(r, dict) or not isinstance(r.get("status"), str) or not isinstance(r.get("reason"), str):
        raise RuleError(f"{cid}: {where} needs a status and a reason")
    if r["status"] not in _STATUSES:
        raise RuleError(f"{cid}: {where} status {r['status']!r} is not one of {sorted(_STATUSES)}")
    if set(r) - allowed:
        raise RuleError(f"{cid}: {where} has unknown key(s) {_keys(set(r) - allowed)}")


def _check_template(cid: str, where: str, text: str) -> None:
    """A reason or extra value may name bound values and constants only, as plain names.
    str.format would otherwise follow attributes and indexes ({x.__class__})."""
    try:
        parts = list(string.Formatter().parse(text))
    except ValueError as e:
        raise RuleError(f"{cid}: {where} has a malformed template: {e}") from None
    for _, field, _, _ in parts:
        if field is not None and not field.isidentifier():
            raise RuleError(f"{cid}: {where} placeholder {{{field}}} must be a plain name")


def _check_cond(cid: str, cond, *, in_where: bool, bound: set) -> None:
    """Refuse a malformed condition. `bound` is the set of names usable here."""
    if not isinstance(cond, dict) or not cond:
        raise RuleError(f"{cid}: a condition must be a non-empty mapping")
    if set(cond) in ({"all"}, {"any"}):
        items = next(iter(cond.values()))
        if not isinstance(items, list) or not items:
            raise RuleError(f"{cid}: all/any needs a non-empty list")
        for c in items:
            _check_cond(cid, c, in_where=in_where, bound=bound)
        return
    if set(cond) == {"not"}:
        _check_cond(cid, cond["not"], in_where=in_where, bound=bound)
        return
    heads = set(cond) & {"var", "item"}
    if len(heads) != 1:
        raise RuleError(f"{cid}: a leaf condition needs exactly one of var or item: {cond}")
    head = heads.pop()
    if head == "item" and not in_where:
        raise RuleError(f"{cid}: an item condition is only allowed inside a where clause")
    if head == "var" and cond["var"] not in bound:
        raise RuleError(f"{cid}: condition uses unbound var {cond['var']!r}")
    ops = set(cond) - {head}
    if len(ops) != 1 or not ops <= _OPS:
        raise RuleError(f"{cid}: a leaf condition needs exactly one known operator, got {_keys(ops)}")
    operand = cond[next(iter(ops))]
    if isinstance(operand, dict):
        if set(operand) == {"var"}:
            if operand["var"] not in bound:
                raise RuleError(f"{cid}: operand uses unbound var {operand['var']!r}")
        elif set(operand) == {"item"}:
            if not in_where:
                raise RuleError(f"{cid}: an item operand is only allowed inside a where clause")
        elif set(operand) != {"const"}:
            raise RuleError(f"{cid}: an operand mapping must be var, item or const: {operand}")


def validate_rule(cid: str, rule) -> None:
    if not isinstance(rule, dict):
        raise RuleError(f"{cid}: rule must be a mapping")
    unknown = set(rule) - _RULE_KEYS
    if unknown:
        raise RuleError(f"{cid}: unknown rule key(s) {_keys(unknown)}")
    if not isinstance(rule.get("file"), str) or not rule["file"]:
        raise RuleError(f"{cid}: rule needs the evidence file it reads")
    also = rule.get("also") or {}
    if not isinstance(also, dict) or not all(isinstance(v, str) and v for v in also.values()):
        raise RuleError(f"{cid}: also must map aliases to file names")
    _need_result(cid, "absent", rule.get("absent"))
    _need_result(cid, "otherwise", rule.get("otherwise"))
    _check_template(cid, "otherwise", rule["otherwise"]["reason"])
    bound: set = set()
    for name, spec in (rule.get("let") or {}).items():
        if not isinstance(spec, dict):
            raise RuleError(f"{cid}: let {name} must be a mapping")
        if "field" in spec:
            if set(spec) - _FIELD_KEYS:
                raise RuleError(f"{cid}: let {name} has unknown key(s) {_keys(set(spec) - _FIELD_KEYS)}")
            if "from" in spec and spec["from"] not in also:
                raise RuleError(f"{cid}: let {name} reads from unknown file alias {spec['from']!r}")
        elif "count" in spec or "collect" in spec:
            kind = "count" if "count" in spec else "collect"
            allowed = _COUNT_KEYS if kind == "count" else _COLLECT_KEYS
            if set(spec) - allowed:
                raise RuleError(f"{cid}: let {name} has unknown key(s) {_keys(set(spec) - allowed)}")
            if spec[kind] not in bound:
                raise RuleError(f"{cid}: let {name} iterates {spec[kind]!r}, which is not bound before it")
            if "where" in spec:
                _check_cond(cid, spec["where"], in_where=True, bound=bound)
        else:
            raise RuleError(f"{cid}: let {name} needs field, count or collect")
        bound.add(name)
    steps = rule.get("steps")
    if not isinstance(steps, list) or not steps:
        raise RuleError(f"{cid}: rule needs at least one step")
    for i, step in enumerate(steps):
        _need_result(cid, f"step {i}", step, frozenset({"when", "status", "reason"}))
        _check_template(cid, f"step {i}", step["reason"])
        _check_cond(cid, step.get("when"), in_where=False, bound=bound)
    for key, ex in (rule.get("extra") or {}).items():
        if not isinstance(ex, dict) or not isinstance(ex.get("value"), str):
            raise RuleError(f"{cid}: extra {key} needs a value")
        # Exact keys only. YAML 1.1 reads a bare `on`/`off`/`yes` key as a boolean, so a
        # typo or such a key would otherwise be dropped silently.
        if set(ex) - {"when", "value", "when_status"}:
            raise RuleError(f"{cid}: extra {key} has unknown key(s) {_keys(set(ex) - {'when', 'value', 'when_status'})}")
        if "when_status" in ex and not isinstance(ex["when_status"], list):
            raise RuleError(f"{cid}: extra {key} when_status must be a list of statuses")
        _check_cond(cid, ex.get("when"), in_where=False, bound=bound)
        _check_template(cid, f"extra {key}", ex["value"])


# ---- evaluation -------------------------------------------------------------

def _get(obj, path: str):
    cur = obj
    for part in str(path).split("."):
        if not isinstance(cur, dict) or part not in cur:
            return _MISSING
        cur = cur[part]
    return cur


def _as_date(v):
    return date.fromisoformat(str(v)[:10])


def _is_date(v) -> bool:
    if not isinstance(v, str):
        return False
    try:
        _as_date(v)
    except ValueError:
        return False
    return True


class _Env:
    def __init__(self, docs: dict, consts: dict, today):
        self.docs = docs          # alias -> parsed file ("" is the main file)
        self.consts = consts
        self.today = today
        self.vals: dict = {}
        self.paths: dict = {}     # var name -> (alias, path) for has_key


def _operand(x, env: _Env, item):
    if isinstance(x, dict):
        if set(x) == {"var"}:
            return env.vals[x["var"]]
        if set(x) == {"const"}:
            if x["const"] not in env.consts:
                raise RuleError(f"unknown constant {x['const']}")
            return env.consts[x["const"]]
        if set(x) == {"item"}:
            v = _get(item, x["item"])
            return None if v is _MISSING else v
    return x


def _apply(op: str, v, arg, env: _Env) -> bool:
    if op == "is_null":
        return (v is None) is bool(arg)
    if op == "not_null":
        return (v is not None) is bool(arg)
    if op == "is_true":
        return (v is True) is bool(arg)
    if op == "is_int":
        return isinstance(v, int) is bool(arg)
    if op == "is_num":
        return (isinstance(v, (int, float)) and not isinstance(v, bool)) is bool(arg)
    if op == "is_date":
        return _is_date(v) is bool(arg)
    if op == "is_list":
        return isinstance(v, list) is bool(arg)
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
    if op == "endswith":
        return isinstance(v, str) and v.endswith(arg)
    if op == "contains":
        return isinstance(v, (list, str)) and arg in v
    if op == "subset_of":
        return isinstance(v, list) and set(v) <= set(arg)
    if op == "superset_of":
        return isinstance(v, list) and set(v) >= set(arg)
    if op == "gt":
        return v > arg
    if op == "ge":
        return v >= arg
    if op == "lt":
        return v < arg
    if op == "le":
        return v <= arg
    if op == "age_days_gt":
        if env.today is None:
            raise RuleError("age_days_gt needs the bundle's assessment_date")
        if not _is_date(v):
            raise TypeError(f"{v!r} is not an ISO date")
        if _as_date(v) > env.today:
            raise EvidenceRejected(f"date {v} is after the assessment date {env.today.isoformat()}")
        return (env.today - _as_date(v)).days > arg
    if op == "same_name":
        return isinstance(v, str) and isinstance(arg, str) and norm_name(v) == norm_name(arg)
    if op == "contains_name":
        return isinstance(v, list) and isinstance(arg, str) and any(
            isinstance(x, str) and norm_name(x) == norm_name(arg) for x in v)
    if op == "after_assessment":
        if env.today is None:
            raise RuleError("after_assessment needs the bundle's assessment_date")
        return (_is_date(v) and _as_date(v) > env.today) is bool(arg)
    if op == "unset":
        return is_unset(v) is bool(arg)
    if op == "any_blank":
        return (not isinstance(v, list) or any(is_unset(x) for x in v)) is bool(arg)
    if op == "open_host":
        return is_open_host(v) is bool(arg)
    if op == "covers_all_addresses":
        return (isinstance(v, list) and covers_all_addresses(v)) is bool(arg)
    raise RuleError(f"unknown operator {op}")  # unreachable after validate_rule


def _holds(cond: dict, env: _Env, item=None) -> bool:
    if "all" in cond:
        return all(_holds(c, env, item) for c in cond["all"])
    if "any" in cond:
        return any(_holds(c, env, item) for c in cond["any"])
    if "not" in cond:
        return not _holds(cond["not"], env, item)
    head = "var" if "var" in cond else "item"
    (op, raw), = ((k, v) for k, v in cond.items() if k != head)
    if head == "var":
        if op == "has_key":
            alias, path = env.paths[cond["var"]]
            return (_get(env.docs.get(alias), path) is not _MISSING) is bool(raw)
        v = env.vals[cond["var"]]
    else:
        got = _get(item, cond["item"])
        if op == "has_key":
            return (got is not _MISSING) is bool(raw)
        v = None if got is _MISSING else got
    return _apply(op, v, _operand(raw, env, item), env)


def _bind(let: dict, env: _Env) -> None:
    for name, spec in let.items():
        if "field" in spec:
            alias = spec.get("from", "")
            got = _get(env.docs.get(alias), spec["field"])
            v = spec.get("default") if got is _MISSING else got
            if spec.get("lower"):
                v = str(v).lower()
            if "or_value" in spec and not v:
                v = spec["or_value"]
            env.paths[name] = (alias, spec["field"])
        else:
            kind = "count" if "count" in spec else "collect"
            seq = env.vals[spec[kind]]
            items = seq if isinstance(seq, list) else []
            where = spec.get("where")
            hits = [it for it in items if where is None or _holds(where, env, it)]
            if kind == "count":
                v = len(hits)
            elif "pick" in spec:
                v = [None if _get(it, spec["pick"]) is _MISSING else _get(it, spec["pick"]) for it in hits]
            else:
                v = hits
        env.vals[name] = v


def evaluate(rule: dict, ctx, consts: dict) -> dict:
    """Run one rule against a bundle context. Returns the same result dict shape the
    Python checks return: status, reason, and any extra keys."""
    doc = ctx.file(rule["file"])
    if doc is None:
        res = {"status": rule["absent"]["status"], "reason": rule["absent"]["reason"]}
    else:
        docs = {"": doc}
        for alias, fname in (rule.get("also") or {}).items():
            docs[alias] = ctx.file(fname)
        env = _Env(docs, consts, getattr(ctx, "assessment_date", None))
        try:
            _bind(rule.get("let") or {}, env)
            chosen = rule["otherwise"]
            for step in rule["steps"]:
                if _holds(step["when"], env):
                    chosen = step
                    break
            fmt = {**consts, **env.vals}
            res = {"status": chosen["status"], "reason": chosen["reason"].format(**fmt)}
            for key, ex in (rule.get("extra") or {}).items():
                if res["status"] in ex.get("when_status", [res["status"]]) and _holds(ex["when"], env):
                    res[key] = ex["value"].format(**fmt)
        except EvidenceRejected as e:
            res = {"status": "fail", "reason": f"evidence rejected: {e}"}
        except TypeError as e:
            # The evidence holds a value of the wrong shape for this rule. Fail closed.
            res = {"status": "fail", "reason": f"evidence has a value of an unexpected type ({e})"}
    if rule.get("evidence_type"):
        res["evidence_type"] = rule["evidence_type"]
    return res
