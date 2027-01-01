#!/usr/bin/env python3
"""
Validate Pramana's emitted OSCAL.

Four classes of check, the same discipline as the portfolio's oscal-bindings:
  * structural conformance   - OSCAL 1.1.2 required fields; 43 controls / 19 groups;
                               every control carries tier/strength/check and a statement.
  * cross-reference integrity - every reviewed control-id and every finding target
                               resolves to a catalog control; finding -> observation/risk
                               links resolve; coverage is honest (one finding per
                               requirement control assessed, no finding for an unassessed
                               control, every not-satisfied finding carries a risk).
  * reproducibility          - a fresh build is byte-identical, and the on-disk artifact
                               matches a fresh build.
  * official-schema          - each emitted document validated against NIST's published
                               OSCAL 1.1.2 JSON Schema (vendored under schema/oscal/), via
                               jsonschema with a tolerant 'pattern' keyword for the few
                               ECMA \\p{...} Unicode-property patterns Python's re cannot
                               compile (everything else - types, required, enums, $refs - is
                               enforced). Absent jsonschema this gate SKIPs loudly.

Run:  python3 tools/oscal_validate.py [bundle_name]
Importable: collect(bundle) -> list[(check_id, ok, detail)]; validate_all(bundle) -> int
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import oscal_export as X  # noqa: E402

SCHEMA_DIR = X.ROOT / "schema" / "oscal"
_OSCAL_RISK_STATUS = {"open", "investigating", "remediating",
                      "deviation-requested", "deviation-approved", "closed"}
_TARGET_STATES = {"satisfied", "not-satisfied"}


def _meta_ok(m: dict) -> bool:
    return all(k in m for k in ("title", "last-modified", "version", "oscal-version"))


def _schema_validator():
    """A Draft7 validator whose 'pattern' keyword tolerates ECMA \\p{...} patterns
    Python's re cannot compile. Returns None if jsonschema is not installed."""
    try:
        import re as _re
        import jsonschema
        from jsonschema.exceptions import ValidationError as _VErr
    except ImportError:
        return None

    def _tolerant_pattern(validator, patrn, instance, schema):  # noqa: ANN001
        if not validator.is_type(instance, "string"):
            return
        try:
            rx = _re.compile(patrn)
        except _re.error:
            return  # Python can't compile \p{...}; the rest of the schema still gates
        if rx.search(instance) is None:
            yield _VErr(f"{instance!r} does not match {patrn!r}")

    return jsonschema.validators.extend(jsonschema.Draft7Validator, {"pattern": _tolerant_pattern})


def collect(bundle: str = X.DEFAULT_BUNDLE) -> list[tuple[str, bool, str]]:
    checks: list = []

    def chk(cid: str, ok, msg: str) -> None:
        checks.append((cid, bool(ok), msg))

    docs = X.build_all(bundle)
    cat = docs["pramana-controls.oscal.json"]["catalog"]
    plan = docs["pramana-assessment-plan.oscal.json"]["assessment-plan"]
    ar = docs["pramana-assessment-results.oscal.json"]["assessment-results"]

    # ── structural: catalog ──────────────────────────────────────────────────────
    ctrl_ids = [c["id"] for g in cat["groups"] for c in g["controls"]]
    chk("V1.1 catalog uuid + metadata", bool(cat.get("uuid")) and _meta_ok(cat["metadata"]),
        f"oscal {cat['metadata'].get('oscal-version')}")
    chk("V1.2 every control has id + title",
        all(c.get("id") and c.get("title") for g in cat["groups"] for c in g["controls"]),
        f"{len(ctrl_ids)} controls")
    chk("V1.3 control ids unique", len(ctrl_ids) == len(set(ctrl_ids)), f"{len(set(ctrl_ids))} unique")
    chk("V1.4 43 controls across 19 groups", len(ctrl_ids) == 43 and len(cat["groups"]) == 19,
        f"{len(ctrl_ids)} controls / {len(cat['groups'])} groups")
    chk("V1.5 every control carries tier/strength/check props",
        all({"tier", "strength", "check"} <= {p["name"] for p in c.get("props", [])}
            for g in cat["groups"] for c in g["controls"]), "all tagged")
    stmt_ids = {p["id"] for g in cat["groups"] for c in g["controls"]
                for p in c["parts"] if p["name"] == "statement"}
    chk("V1.6 every control has a statement part", len(stmt_ids) == len(ctrl_ids),
        f"{len(stmt_ids)} statements")
    catalog_ids = set(ctrl_ids)

    # ── structural + cross-ref: plan ─────────────────────────────────────────────
    chk("V2.1 plan uuid + metadata", bool(plan.get("uuid")) and _meta_ok(plan["metadata"]), "ok")
    chk("V2.2 import-ssp discloses the no-SSP simplification",
        "no System Security Plan" in plan["import-ssp"].get("remarks", ""), "disclosed, not hidden")
    sels = plan["reviewed-controls"]["control-selections"]
    chk("V2.3 reviewed-controls carry include-controls/include-all",
        all(("include-controls" in s or "include-all" in s) for s in sels), "shape ok")
    plan_ids = [ic["control-id"] for s in sels for ic in s.get("include-controls", [])]
    bad_plan = [i for i in plan_ids if i not in catalog_ids]
    chk("V2.4 every reviewed control-id resolves to a catalog control", not bad_plan,
        "all resolve" if not bad_plan else str(bad_plan[:4]))

    # ── structural + cross-ref: results ──────────────────────────────────────────
    res = ar["results"][0]
    chk("V3.1 AR uuid + metadata + import-ap links the plan",
        bool(ar.get("uuid")) and _meta_ok(ar["metadata"])
        and ar["import-ap"]["href"] == "pramana-assessment-plan.oscal.json", "linked")
    chk("V3.2 result has start + reviewed-controls",
        bool(res.get("start")) and bool(res.get("reviewed-controls")), "ok")
    bad_sel: list = []

    def _walk(o, path=""):
        if isinstance(o, dict):
            if "control-selections" in o:
                for i, s in enumerate(o["control-selections"]):
                    if "include-all" not in s and "include-controls" not in s:
                        bad_sel.append(f"{path}[{i}]")
            for k, v in o.items():
                _walk(v, path + "/" + k)
        elif isinstance(o, list):
            for i, v in enumerate(o):
                _walk(v, f"{path}[{i}]")

    _walk(plan)
    _walk(ar)
    chk("V3.3 every control-selection carries include-all/include-controls", not bad_sel,
        "all conformant" if not bad_sel else str(bad_sel[:2]))
    dangling_t = [f["target"]["target-id"] for f in res["findings"]
                  if f["target"]["target-id"] not in stmt_ids]
    chk("V3.4 every finding target resolves to a catalog statement", not dangling_t,
        "all resolve" if not dangling_t else str(dangling_t[:3]))
    bad_state = [f["target"]["status"]["state"] for f in res["findings"]
                 if f["target"]["status"]["state"] not in _TARGET_STATES]
    chk("V3.5 finding objective states use the OSCAL vocabulary", not bad_state,
        "ok" if not bad_state else str(set(bad_state)))
    obs_ids = {o["uuid"] for o in res["observations"]}
    risk_ids = {r["uuid"] for r in res["risks"]}
    links_ok = all(
        all(ro["observation-uuid"] in obs_ids for ro in f.get("related-observations", []))
        and all(rr["risk-uuid"] in risk_ids for rr in f.get("related-risks", []))
        for f in res["findings"])
    chk("V3.6 finding→observation/risk links all resolve", links_ok, "fully linked")
    bad_rs = [r["status"] for r in res["risks"] if r["status"] not in _OSCAL_RISK_STATUS]
    chk("V3.7 risk statuses use the OSCAL vocabulary", not bad_rs,
        "all legal" if not bad_rs else str(set(bad_rs)))

    # ── coverage honesty ─────────────────────────────────────────────────────────
    sc = X.A.assess(X.A.load_catalog(), *X.A.load_bundle(X.BUNDLES / bundle), X.A.S.load_policy(X.A.DEMO_POLICY))
    req_assessed = sorted(cid for area in sc["areas"].values()
                          for cid, c in area["controls"].items()
                          if c.get("role", "requirement") == "requirement")
    chk("V4.1 one finding per requirement control assessed, no more",
        len(res["findings"]) == len(req_assessed),
        f"{len(res['findings'])} findings == {len(req_assessed)} requirement controls")
    ns = [f for f in res["findings"] if f["target"]["status"]["state"] == "not-satisfied"]
    chk("V4.2 every not-satisfied finding carries a risk",
        all(f.get("related-risks") for f in ns) and len(res["risks"]) == len(ns),
        f"{len(ns)} gaps ↔ {len(res['risks'])} risks")
    finding_ctrls = {f["target"]["target-id"][:-5] for f in res["findings"]}  # strip _stmt
    chk("V4.3 no finding for an unassessed control",
        finding_ctrls <= {X._ctrl_oscal_id(c) for c in req_assessed}, "scope honest")

    # ── reproducibility ──────────────────────────────────────────────────────────
    dumps1 = {k: X._dumps(v) for k, v in docs.items()}
    docs2 = X.build_all(bundle)
    dumps2 = {k: X._dumps(v) for k, v in docs2.items()}
    chk("V5.1 regeneration is byte-identical (deterministic uuids + fixed clock)",
        dumps1 == dumps2, "byte-stable")
    paths = X.write_all(bundle)
    disk_ok = all(paths[k].read_text(encoding="utf-8") == dumps1[k] for k in paths)
    chk("V5.2 on-disk artifact matches a fresh build", disk_ok, "disk == source")

    # ── official NIST OSCAL 1.1.2 JSON Schema conformance ────────────────────────
    validator = _schema_validator()
    if validator is None:
        chk("V6 official-schema conformance", True,
            "SKIP - jsonschema not installed (pip install jsonschema; structural checks still gate)")
    else:
        pairs = [
            ("pramana-controls.oscal.json", "oscal_catalog_schema.json"),
            ("pramana-assessment-plan.oscal.json", "oscal_assessment-plan_schema.json"),
            ("pramana-assessment-results.oscal.json", "oscal_assessment-results_schema.json"),
        ]
        for fname, sname in pairs:
            schema = json.loads((SCHEMA_DIR / sname).read_text())
            errs = sorted(validator(schema).iter_errors(docs[fname]),
                          key=lambda e: list(e.absolute_path))
            detail = "conformant against NIST's published JSON Schema"
            if errs:
                e0 = errs[0]
                detail = f"{len(errs)} error(s); first at /{'/'.join(map(str, e0.absolute_path))}: {e0.message[:110]}"
            chk(f"V6 {fname} ⇢ {sname}", not errs, detail)

    return checks


def validate_all(bundle: str = X.DEFAULT_BUNDLE) -> int:
    print(f"Pramana OSCAL validation ({bundle})")
    print("=" * 58)
    checks = collect(bundle)
    for cid, ok, msg in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {cid} · {msg}")
    failed = sum(1 for _, ok, _ in checks if not ok)
    print("=" * 58)
    print(f"Summary: {len(checks) - failed} PASS · {failed} FAIL · {len(checks)} total")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(validate_all(sys.argv[1] if len(sys.argv) > 1 else X.DEFAULT_BUNDLE))
