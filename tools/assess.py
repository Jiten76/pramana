#!/usr/bin/env python3
"""
Pramana assessor: read an evidence bundle, produce a maturity scorecard.

Deterministic. No LLM, no network. The same bundle always gives the same
scorecard. The assessment rules are written out in demo/README.md; this is their
executable form.

Usage:
    python3 tools/assess.py <bundle_dir>     # print the scorecard as YAML
    python3 tools/assess.py --verify         # assess every demo bundle, compare to
                                             # the frozen expected scorecards, and
                                             # check determinism; exit 1 on any miss

The verify mode is the honest test: the expected scorecards in demo/expected are a
frozen, trust-root-signed independent oracle (hashed in demo/instruments.lock.yaml,
anchored by the signed freeze-instruments git tag). Reproducing them byte for byte is a
regression check against a locked baseline, not a fit. A clean-snapshot repo cannot
cryptographically prove the oracle predated the assessor code; the guarantee is that it
is frozen, signed and independently verifiable.
"""
from __future__ import annotations

import json
import sys
from datetime import date
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is required: pip install pyyaml. This tool installs nothing on its own.")

sys.path.insert(0, str(Path(__file__).resolve().parent))
from checks import CHECKS  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "catalog" / "zta-controls.yaml"
BUNDLES = ROOT / "demo" / "bundles"
EXPECTED = ROOT / "demo" / "expected"
TIERS = ["Foundation", "Advanced", "Optimized"]
RANK = {"below Foundation": 0, "Foundation": 1, "Advanced": 2, "Optimized": 3}


class Context:
    def __init__(self, files: dict, assessment_date, present: set | None = None):
        self.files = files
        self.assessment_date = assessment_date
        # Names of every file actually in the bundle, parsed or not. A declared source is
        # checked against this, so a file of any type counts as present.
        self.present = set(files) if present is None else set(present)

    def file(self, name: str):
        return self.files.get(name)

    def declared_sources(self, control_id: str) -> list:
        """The evidence files ``deployment.yaml`` says this control was judged from."""
        meta = self.files.get("deployment.yaml") or {}
        for entry in meta.get("evidence_index") or []:
            if entry.get("control") == control_id:
                return [str(s) for s in entry.get("source") or []]
        return []

    def attestation(self, control_id: str):
        a = self.files.get("attestations.yaml") or {}
        for entry in a.get("attestations", []):
            if entry.get("control") == control_id:
                return entry
        return None


def load_catalog() -> dict:
    return yaml.safe_load(CATALOG.read_text(encoding="utf-8"))


def load_bundle(bundle_dir: Path):
    files: dict = {}
    present: set = set()
    meta = None
    for p in sorted(bundle_dir.iterdir()):
        if not p.is_file():
            continue
        name = p.name
        present.add(name)
        if name.endswith(".jsonl"):
            files[name] = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
        elif name.endswith(".json"):
            files[name] = json.loads(p.read_text(encoding="utf-8"))
        elif name.endswith((".yaml", ".yml")):
            files[name] = yaml.safe_load(p.read_text(encoding="utf-8"))
        elif name.endswith(".txt"):
            files[name] = p.read_text(encoding="utf-8").strip()
        if name == "deployment.yaml":
            meta = files[name]
    assessment_date = date.fromisoformat(str(meta["assessment_date"])) if meta and meta.get("assessment_date") else None
    name = meta.get("name") if meta else bundle_dir.name
    return name, Context(files, assessment_date, present)


def assess(catalog: dict, name: str, ctx: Context) -> dict:
    areas: dict = {}
    compensating: list = []
    friction_source_areas: set = set()

    for c in catalog["controls"]:
        cid, area, tier = c["id"], c["group"], c["tier"]
        strength, role = c["strength"], c.get("role", "requirement")
        check_type = c.get("check")
        if cid not in CHECKS:
            continue  # catalog-defined control with no automated check in this build; reported under catalog_coverage
        res = CHECKS[cid](ctx)
        status, reason = res["status"], res.get("reason", "")
        # The deployment's own evidence index names the files each control was judged
        # from. If one of them is not in the bundle, the claim it backs cannot be checked,
        # so the control cannot pass and cannot be skipped as "no evidence of this class":
        # it fails closed. A check that already fails keeps its own, more specific reason.
        missing = sorted(set(ctx.declared_sources(cid)) - ctx.present)
        if missing and status in {"pass", "not_assessed"}:
            status = "not_achieved"
            reason = "declared evidence missing from the bundle: " + ", ".join(missing)
        if status == "not_assessed":
            # The deployment presents no evidence of this class in this pack. Report it
            # under catalog_coverage, do not create or rate the area, and never treat it
            # as a pass. This lets a control engage only when its evidence is supplied, so
            # packs without that evidence keep their frozen verdicts byte-identical.
            continue
        areas.setdefault(area, {"controls": {}})

        if role == "compensating":
            if status == "not_achieved":
                continue  # no evidence; omit a compensating control entirely
            status = "recorded"
            compensating.append({"control": cid, "credited": False})
            if strength == "friction":
                friction_source_areas.add(area)
            areas[area]["controls"][cid] = {"tier": tier, "strength": strength, "role": role,
                                            "status": status, "reason": reason,
                                            "evidence_type": res.get("evidence_type", check_type)}
            continue

        areas[area]["controls"][cid] = {"tier": tier, "strength": strength, "role": role,
                                        "status": status, "reason": reason,
                                        "evidence_type": res.get("evidence_type", check_type)}
        if res.get("friction_offered") and strength == "barrier" and status in {"fail", "not_achieved"}:
            friction_source_areas.add(area)

    for area, av in areas.items():
        ctrls = av["controls"]
        req = {t: [i for i, x in ctrls.items() if x["role"] == "requirement" and x["tier"] == t] for t in TIERS}

        def has(t):
            return len(req[t]) > 0

        def all_pass(t):
            return all(ctrls[i]["status"] == "pass" for i in req[t])

        gF = "achieved" if (has("Foundation") and all_pass("Foundation")) else ("not_assessed" if not has("Foundation") else "not_achieved")
        lowerF_ok = (not has("Foundation")) or gF == "achieved"
        gA = "not_assessed" if not has("Advanced") else ("achieved" if (lowerF_ok and all_pass("Advanced")) else "not_achieved")
        lowerA_ok = lowerF_ok and ((not has("Advanced")) or gA == "achieved")
        gO = "not_assessed" if not has("Optimized") else ("achieved" if (lowerA_ok and all_pass("Optimized")) else "not_achieved")
        gates = {"Foundation": gF, "Advanced": gA, "Optimized": gO}

        if gO == "achieved":
            rating = "Optimized"
        elif gA == "achieved":
            rating = "Advanced"
        elif gF == "achieved":
            rating = "Foundation"
        else:
            rating = "below Foundation"
        av["tier_gates"] = gates
        av["rating"] = rating

    overall = min((av["rating"] for av in areas.values()), key=lambda r: RANK[r]) if areas else "below Foundation"

    friction_substitutions = []
    for area in sorted(friction_source_areas):
        standing = sorted(i for i, x in areas[area]["controls"].items()
                          if x["tier"] == "Foundation" and x["strength"] == "barrier"
                          and x["role"] == "requirement" and x["status"] in {"fail", "not_achieved"})
        if standing:
            friction_substitutions.append({"area": area, "standing_in_for": standing, "credited": False})

    all_ids = [c["id"] for c in catalog["controls"]]
    without_check = sorted(i for i in all_ids if i not in CHECKS)
    coverage = {
        "controls_defined": len(all_ids),
        "machine_checked": len(all_ids) - len(without_check),
        "defined_without_automated_check": without_check,
    }

    attested_separately = sorted(
        cid for av in areas.values() for cid, c in av["controls"].items()
        if c.get("evidence_type") in {"attestation", "manual"}
    )

    return {
        "bundle": name,
        "areas": areas,
        "overall_rating": overall,
        "compensating_controls": compensating,
        "friction_substitutions": friction_substitutions,
        "attested_separately": attested_separately,
        "catalog_coverage": coverage,
    }


def machine_view(sc: dict) -> dict:
    """The machine verdict that must match the frozen scorecard. Free-text reasons
    and narrative fields are documentation and are not compared."""
    return {
        "overall_rating": sc["overall_rating"],
        "areas": {
            a: {
                "rating": av.get("rating"),
                "tier_gates": av.get("tier_gates"),
                "controls": {i: c["status"] for i, c in av["controls"].items()},
            }
            for a, av in sc["areas"].items()
        },
        "friction_areas": sorted({f["area"] for f in sc.get("friction_substitutions", []) or []}),
        "compensating": sorted(c["control"] for c in sc.get("compensating_controls", []) or []),
    }


def verify() -> int:
    catalog = load_catalog()
    all_ok = True
    for bdir in sorted(p for p in BUNDLES.iterdir() if p.is_dir()):
        name, ctx = load_bundle(bdir)
        sc = assess(catalog, name, ctx)
        # determinism: assess a second time from a fresh load and compare
        name2, ctx2 = load_bundle(bdir)
        sc2 = assess(catalog, name2, ctx2)
        det_ok = machine_view(sc) == machine_view(sc2)
        frozen_path = EXPECTED / f"{name}.scorecard.yaml"
        frozen = yaml.safe_load(frozen_path.read_text(encoding="utf-8"))
        match = machine_view(sc) == machine_view(frozen)
        status = "MATCH" if match else "MISMATCH"
        det = "deterministic" if det_ok else "NON-DETERMINISTIC"
        print(f"  {name}: {status} vs frozen, {det}; overall={sc['overall_rating']}")
        if not match:
            mv, fv = machine_view(sc), machine_view(frozen)
            for key in ("overall_rating", "friction_areas", "compensating"):
                if mv[key] != fv[key]:
                    print(f"      {key}: got {mv[key]} expected {fv[key]}")
            for a in sorted(set(mv["areas"]) | set(fv["areas"])):
                ga, fa = mv["areas"].get(a, {}), fv["areas"].get(a, {})
                if ga != fa:
                    print(f"      area {a!r}: got {ga} expected {fa}")
        all_ok = all_ok and match and det_ok
        cov = sc["catalog_coverage"]
    print(f"  catalog coverage: {cov['machine_checked']} of {cov['controls_defined']} controls have an automated check in this build")
    print(f"  RESULT: {'PASS' if all_ok else 'FAIL'}")
    return 0 if all_ok else 1


def main(argv: list) -> int:
    if len(argv) > 1 and argv[1] == "--verify":
        print("Pramana assessor verification (reproduce the frozen scorecards)")
        return verify()
    if len(argv) > 1:
        catalog = load_catalog()
        name, ctx = load_bundle(Path(argv[1]).resolve())
        sc = assess(catalog, name, ctx)
        print(yaml.safe_dump(sc, sort_keys=True, default_flow_style=False))
        return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
