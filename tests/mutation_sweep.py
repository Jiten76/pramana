#!/usr/bin/env python3
"""Mutation sweep for the stage 3 checks (CONFIG_CHECKS_SPEC.md).

It removes each step of each stage 3 rule in turn, disables each guard that returns a
non-pass result in the five Python checks and the detection-rule replayer, and inverts
each rule-kind result. Every mutant must make at least one test in
tests/test_config_checks.py fail; a survivor means a step has no test. Exits 1 on any
survivor. Not collected by pytest (no test_ prefix); run it directly:

    python3 tests/mutation_sweep.py
"""
import ast
import copy
import importlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import checks as C  # noqa: E402
import test_config_checks as T  # noqa: E402

TESTS = [v for k, v in sorted(vars(T).items()) if k.startswith("test_") and callable(v)]
STAGE3_RULES = [c for c in T.STAGE3 if c in C.RULES]
SRC = (ROOT / "tools" / "checks.py").read_text()
TARGET_FUNCS = {"_check_eval", "_targets", "_rule_hits", "_detect_replay", "_injection_replay", "check_sc_02",
                "check_cp_01", "check_cp_02", "_pinned_digests", "_value_secrets"}


def killed() -> bool:
    for fn in TESTS:
        try:
            fn()
        except Exception:
            return True
    return False


def exec_into_module(src: str):
    code = compile(src, str(ROOT / "tools" / "checks.py"), "exec")
    exec(code, C.__dict__)


survivors, total = [], 0

# 1. rules: drop each step
for cid in STAGE3_RULES:
    rule = C.RULES[cid]
    steps = rule["steps"]
    for i in range(len(steps)):
        total += 1
        saved = copy.deepcopy(steps)
        del steps[i]
        if not killed():
            survivors.append(f"{cid} step {i} removed: {saved[i]['reason'][:70]}")
        steps[:] = saved

# 2. Python checks: disable each non-pass guard; invert each rule-kind result
tree = ast.parse(SRC)


class Find(ast.NodeVisitor):
    def __init__(self):
        self.sites, self.fn = [], None

    def visit_FunctionDef(self, node):
        prev, self.fn = self.fn, node.name
        self.generic_visit(node)
        self.fn = prev

    def visit_If(self, node):
        if self.fn in TARGET_FUNCS:
            body_txt = ast.unparse(node.body[0]) if node.body else ""
            if ("_res(" in body_txt and "_res('pass'" not in body_txt) or body_txt.startswith("raise") \
                    or body_txt.startswith("continue") or body_txt.startswith("return True"):
                self.sites.append(("guard", node.lineno))
        self.generic_visit(node)

    def visit_Return(self, node):
        if self.fn == "_rule_hits" and node.value is not None and "any(" in ast.unparse(node.value) or \
                (self.fn == "_rule_hits" and isinstance(node.value, ast.Compare)):
            self.sites.append(("invert", node.lineno))
        self.generic_visit(node)


f = Find()
f.visit(tree)


class Mutate(ast.NodeTransformer):
    def __init__(self, kind, line):
        self.kind, self.line = kind, line

    def visit_If(self, node):
        self.generic_visit(node)
        if self.kind == "guard" and node.lineno == self.line:
            node.test = ast.Constant(False)
        return node

    def visit_Return(self, node):
        if self.kind == "invert" and node.lineno == self.line:
            node.value = ast.UnaryOp(ast.Not(), node.value)
        return node


lines = SRC.splitlines()
for kind, line in f.sites:
    total += 1
    mt = ast.fix_missing_locations(Mutate(kind, line).visit(ast.parse(SRC)))
    exec_into_module(ast.unparse(mt))
    if not killed():
        survivors.append(f"checks.py:{line} {kind}: {lines[line - 1].strip()[:90]}")
    exec_into_module(SRC)

print(f"mutants: {total}, killed: {total - len(survivors)}, survived: {len(survivors)}")
for s in survivors:
    print("  SURVIVED", s)
sys.exit(1 if survivors else 0)
