#!/usr/bin/env python3
"""
Validate the Pramana control catalog against schema/control.schema.json.

The catalog uses the FINOS CCC field vocabulary and id grammar (group, title,
objective, assessment-requirements with TLP applicability, guidelines and threats
crosswalks) under the Pramana PRA namespace, plus Pramana extensions (tier,
strength, role, check, evidence, source).

Dependency-light: stdlib plus PyYAML. Enums and patterns are read from the schema
so the two cannot drift. If `jsonschema` is importable a full formal validation runs
as well; the structural checks below enforce the same constraints without it.

Usage:
    python3 tools/validate.py [catalog.yaml]
Exit 0 when valid, 1 otherwise.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is required: pip install pyyaml. This validator installs nothing on its own.")

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "schema" / "control.schema.json"
DEFAULT_CATALOG = ROOT / "catalog" / "zta-controls.yaml"


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def load_yaml(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


class Report:
    def __init__(self) -> None:
        self.errors: list[str] = []

    def check(self, ok: bool, msg: str) -> None:
        if not ok:
            self.errors.append(msg)

    def ok(self) -> bool:
        return not self.errors


def structural_checks(catalog: dict, schema: dict, rep: Report) -> None:
    defs = schema["$defs"]
    required = schema["required"]
    id_pattern = re.compile(schema["properties"]["id"]["pattern"])
    ar_pattern = re.compile(defs["assessmentRequirement"]["properties"]["id"]["pattern"])
    group_enum = set(defs["group"]["enum"])
    tier_enum = set(defs["tier"]["enum"])
    strength_enum = set(defs["strength"]["enum"])
    check_enum = set(defs["check"]["enum"])
    role_enum = set(schema["properties"]["role"]["enum"])
    tlp_enum = set(defs["tlp"]["enum"])
    attest_required = defs["attestation"]["required"]

    md = catalog.get("metadata")
    rep.check(isinstance(md, dict), "metadata: missing or not a mapping")
    if isinstance(md, dict):
        for key in ("name", "catalog_version", "tier_order"):
            rep.check(key in md, f"metadata.{key}: missing")
        if "tier_order" in md:
            rep.check(md["tier_order"] == ["Foundation", "Advanced", "Optimized"],
                      "metadata.tier_order: must be [Foundation, Advanced, Optimized]")

    controls = catalog.get("controls")
    rep.check(isinstance(controls, list) and len(controls) > 0, "controls: missing or empty")
    if not isinstance(controls, list):
        return

    seen: set = set()
    for i, c in enumerate(controls):
        cid = c.get("id", f"<index {i}>") if isinstance(c, dict) else f"<index {i}>"
        where = f"control {cid}"
        if not isinstance(c, dict):
            rep.check(False, f"{where}: not a mapping")
            continue

        for key in required:
            rep.check(key in c, f"{where}: required field '{key}' missing")

        if "id" in c:
            rep.check(bool(id_pattern.fullmatch(str(c["id"]))), f"{where}: id does not match {id_pattern.pattern}")
            rep.check(c["id"] not in seen, f"{where}: duplicate id")
            seen.add(c["id"])
        rep.check(c.get("group") in group_enum, f"{where}: group '{c.get('group')}' not in enum")
        rep.check(c.get("tier") in tier_enum, f"{where}: tier '{c.get('tier')}' not in enum")
        rep.check(c.get("strength") in strength_enum, f"{where}: strength '{c.get('strength')}' not in enum")
        rep.check(c.get("check") in check_enum, f"{where}: check '{c.get('check')}' not in enum")
        if "role" in c:
            rep.check(c["role"] in role_enum, f"{where}: role '{c['role']}' not in enum")
        rep.check(isinstance(c.get("title"), str) and c.get("title", "").strip() != "",
                  f"{where}: title must be a non-empty string")
        rep.check(isinstance(c.get("objective"), str) and c.get("objective", "").strip() != "",
                  f"{where}: objective must be a non-empty string")

        ev = c.get("evidence")
        rep.check(isinstance(ev, list) and len(ev) >= 1 and all(isinstance(x, str) and x.strip() for x in ev),
                  f"{where}: evidence must be a non-empty list of non-empty strings")

        ars = c.get("assessment-requirements")
        if isinstance(ars, list) and ars:
            for j, ar in enumerate(ars):
                aw = f"{where}: assessment-requirements[{j}]"
                if not isinstance(ar, dict):
                    rep.check(False, f"{aw}: not a mapping")
                    continue
                rep.check(bool(ar_pattern.fullmatch(str(ar.get("id", "")))), f"{aw}: id does not match {ar_pattern.pattern}")
                rep.check(isinstance(ar.get("text"), str) and ar.get("text", "").strip() != "", f"{aw}: text must be non-empty")
                app = ar.get("applicability")
                rep.check(isinstance(app, list) and len(app) >= 1 and all(x in tlp_enum for x in app),
                          f"{aw}: applicability must be a non-empty list of TLP values")
        else:
            rep.check(False, f"{where}: assessment-requirements must be a non-empty list")

        for field in ("guidelines", "threats"):
            groups = c.get(field)
            if groups is None:
                continue
            rep.check(isinstance(groups, list), f"{where}: {field} must be a list")
            for g in groups or []:
                rep.check(isinstance(g, dict) and isinstance(g.get("reference-id"), str),
                          f"{where}: {field} group needs a reference-id")
                ents = g.get("entries") if isinstance(g, dict) else None
                rep.check(isinstance(ents, list) and len(ents) >= 1, f"{where}: {field} group needs non-empty entries")
                for e in ents or []:
                    rep.check(isinstance(e, dict) and isinstance(e.get("reference-id"), str),
                              f"{where}: {field} entry needs a reference-id")
                if isinstance(g, dict) and ("verified_by" in g or "verified_on" in g):
                    vb, vo = g.get("verified_by"), g.get("verified_on")
                    rep.check(isinstance(vb, str) and vb.strip() != "",
                              f"{where}: {field} group verified_by must name the verifier")
                    rep.check(isinstance(vo, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", vo) is not None,
                              f"{where}: {field} group verified_on must be a YYYY-MM-DD date")

        src = c.get("source")
        if isinstance(src, dict):
            rep.check(isinstance(src.get("guide"), str) and src.get("guide", "").strip() != "",
                      f"{where}: source.guide must be a non-empty string")
            rep.check(("anchor" not in src) or (src["anchor"] is None) or isinstance(src["anchor"], str),
                      f"{where}: source.anchor must be a string or null")
        else:
            rep.check(False, f"{where}: source must be a mapping")

        if c.get("check") in ("attestation", "manual"):
            att = c.get("attestation")
            rep.check(isinstance(att, dict), f"{where}: attestation required when check is {c.get('check')}")
            if isinstance(att, dict):
                for key in attest_required:
                    rep.check(key in att, f"{where}: attestation.{key} missing")
                riv = att.get("review_interval_days")
                rep.check(isinstance(riv, int) and not isinstance(riv, bool) and riv >= 1,
                          f"{where}: attestation.review_interval_days must be an integer >= 1")


def formal_check(catalog: dict, schema: dict, rep: Report) -> str:
    try:
        import jsonschema
    except ImportError:
        return "jsonschema not installed; formal schema validation skipped (structural checks still ran)"
    validator = jsonschema.Draft202012Validator(schema)
    for i, c in enumerate(catalog.get("controls", [])):
        for err in validator.iter_errors(c):
            cid = c.get("id", f"<index {i}>") if isinstance(c, dict) else f"<index {i}>"
            rep.errors.append(f"control {cid}: schema: {err.message} (at {list(err.absolute_path)})")
    return "jsonschema formal validation ran"


def rules_checks(catalog: dict, rep: Report) -> None:
    """catalog/rules.yaml: every rule is well formed and names a control in the catalog."""
    rules_path = ROOT / "catalog" / "rules.yaml"
    if not rules_path.exists():
        return
    sys.path.insert(0, str(ROOT / "tools"))
    from rules import RuleError, load_rules  # noqa: E402
    try:
        rules = load_rules(rules_path)
    except RuleError as e:
        rep.errors.append(f"rules.yaml: {e}")
        return
    ids = {c.get("id") for c in catalog.get("controls", []) or []}
    for cid in rules:
        if cid not in ids:
            rep.errors.append(f"rules.yaml: rule {cid} names no control in the catalog")


def main(argv: list[str]) -> int:
    catalog_path = Path(argv[1]).resolve() if len(argv) > 1 else DEFAULT_CATALOG
    schema = load_json(SCHEMA_PATH)
    catalog = load_yaml(catalog_path)

    rep = Report()
    structural_checks(catalog, schema, rep)
    formal_note = formal_check(catalog, schema, rep)
    rules_checks(catalog, rep)

    n = len(catalog.get("controls", []) or [])
    print("Pramana catalog validation")
    print(f"  catalog: {catalog_path}")
    print(f"  schema:  {SCHEMA_PATH}")
    print(f"  controls: {n}")
    print(f"  {formal_note}")
    if rep.ok():
        print(f"  RESULT: PASS ({n} controls valid)")
        return 0
    print(f"  RESULT: FAIL ({len(rep.errors)} error(s))")
    for e in rep.errors:
        print(f"    - {e}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
