#!/usr/bin/env python3
"""Take each guard out of the assessor, one at a time, and see whether anything notices.

tests/mutation_sweep.py does this for the config checks. This does it for the rest: every
`if` that refuses, fails or lowers a result in the run-pack checks, the identity, permission
and logging checks, the comparisons between files, tools/standing.py and tools/assess.py.
A guard is noticed when a test fails, or when one of the changes in tests/semantic_sweep.py
gets a pass it should not. Exits 1 if a guard can be removed unseen. Run it directly; it takes
some minutes:

    python3 tests/guard_sweep.py [--workers 3]
"""
from __future__ import annotations

import argparse
import ast
import copy
import functools
import inspect
import random
import shutil
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for d in ("tests", "tools"):
    sys.path.insert(0, str(ROOT / d))
sys.dont_write_bytecode = True

import assess as A                      # noqa: E402
import checks as C                      # noqa: E402
import evidence_chain as E              # noqa: E402
import standing as S                    # noqa: E402
import semantic_sweep as W              # noqa: E402

DONE_ELSEWHERE = {"_check_eval", "_targets", "_rule_hits", "_detect_replay", "_injection_replay", "check_sc_02",
                  "check_cp_01", "check_cp_02", "_pinned_digests", "_value_secrets"}
MODULES = {"checks": C, "standing": S, "assess": A}
ONLY = {"standing": {"problem", "establish", "ledger_problem", "unread_fields", "load_policy"}, "assess": {"_standing_of", "assess", "_yaml_mapping"}}
SLOW = {"test_every_known_way_of_making_a_control_untrue_is_noticed"}


def refuses(node: ast.If) -> bool:
    text = "\n".join(ast.unparse(x) for x in node.body)
    if "_res('pass'" in text and "_res('fail'" not in text:
        return False
    return any(w in text for w in ("_res(", "return (", "return no(", "return f'", "return f\"", "raise ", ".append(", "return 'declared'",
                                   "return 'not_achieved'", "status = 'not_achieved'", "status, reason = ('fail'", "return True", "return p"))


def sites() -> list:
    out = []
    for name, mod in MODULES.items():
        tree = ast.parse((ROOT / "tools" / f"{name}.py").read_text())
        for fn in ast.walk(tree):
            if isinstance(fn, ast.FunctionDef) and fn.name not in DONE_ELSEWHERE and fn.name in ONLY.get(name, {fn.name}) \
                    and fn.name not in ("main", "verify"):
                out += [(name, x.lineno, fn.name) for x in ast.walk(fn) if isinstance(x, ast.If) and refuses(x)]
    return sorted(set(out))


class Out(ast.NodeTransformer):
    def __init__(self, line):
        self.line = line

    def visit_If(self, node):
        self.generic_visit(node)
        if node.lineno == self.line:
            node.test = ast.Constant(False)
        return node


def _load(name: str, line: int | None) -> None:
    src = (ROOT / "tools" / f"{name}.py").read_text()
    tree = ast.parse(src)
    if line is not None:
        tree = ast.fix_missing_locations(Out(line).visit(tree))
    exec(compile(tree, f"{name}.py", "exec"), MODULES[name].__dict__)
    A.CHECKS, A.real_chain = C.CHECKS, C.real_chain


STATE: dict = {}


def _init() -> None:
    real = E._ssh_verify
    E._ssh_verify = S._ssh_verify = functools.lru_cache(None)(real)
    own = (E.TRUST_ROOT_IDENTITY, E.TRUST_ROOT_PUBKEY, E.TRUST_ROOT_ALLOWED_SIGNERS)
    import test_assessor
    import test_checks_hardening
    import test_config_checks
    import test_deep_attacks
    import test_evidence_checks
    import test_guards
    import test_live_ingest
    import test_real_delegation
    import test_supply_chain_and_posture
    mods = (test_checks_hardening, test_evidence_checks, test_real_delegation, test_supply_chain_and_posture, test_config_checks,
            test_assessor, test_live_ingest, test_deep_attacks, test_guards)
    tests = [v for m in mods for k, v in sorted(vars(m).items()) if k.startswith("test_") and callable(v) and k not in SLOW]
    W._init(str(ROOT / "tools"), [str(ROOT / "demo" / "live" / "live-sakshi-delegation")])
    swept = (E.TRUST_ROOT_IDENTITY, E.TRUST_ROOT_PUBKEY, E.TRUST_ROOT_ALLOWED_SIGNERS)
    cases = []
    for i, fn in enumerate(W.OPS):
        for k in range(8):              # a mutation picks one of several forms: try more than one
            f = copy.deepcopy(W._STATE["base"][0])
            untrue = fn(f, random.Random(1000 * i + k))
            if untrue:
                d = W._STATE["d"] / f"g{i}-{k}"
                W.write(f, d)
                cases.append((d, untrue))
    STATE.update(tests=tests, cases=cases, own=own, swept=swept)


def _trust(which: str) -> None:
    E.TRUST_ROOT_IDENTITY, E.TRUST_ROOT_PUBKEY, E.TRUST_ROOT_ALLOWED_SIGNERS = STATE[which]


def _noticed() -> str | None:
    _trust("own")
    for fn in STATE["tests"]:
        d = Path(tempfile.mkdtemp(prefix="guard-"))
        try:
            fn(*([d] if inspect.signature(fn).parameters else []))
        except Exception:  # noqa: BLE001 - any failure is the test noticing
            return fn.__name__
        finally:
            shutil.rmtree(d)
    _trust("swept")
    for d, untrue in STATE["cases"]:
        got = W.judge_bundle(d)
        if any(got.get(c) == "pass" for c in untrue):
            return d.name
    return None


def one(site: tuple) -> tuple:
    name, line, fn = site
    try:
        _load(name, line)
        return site, _noticed()
    finally:
        _load(name, None)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=3)
    a = ap.parse_args()
    todo = sites()
    unseen = []
    with ProcessPoolExecutor(a.workers, initializer=_init) as ex:
        assert next(iter(ex.map(_clean, [0]))) is None, "something fails before any guard is removed"
        for site, by in ex.map(one, todo):
            if by is None:
                unseen.append(site)
    print(f"guards removed: {len(todo)}, noticed: {len(todo) - len(unseen)}, unseen: {len(unseen)}")
    for name, line, fn in unseen:
        print(f"  UNSEEN {name}.py:{line} {fn}: {(ROOT / 'tools' / f'{name}.py').read_text().splitlines()[line - 1].strip()[:110]}")
    return 1 if unseen else 0


def _clean(_) -> str | None:
    return _noticed()


if __name__ == "__main__":
    sys.exit(main())
