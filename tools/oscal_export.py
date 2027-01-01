#!/usr/bin/env python3
"""
Pramana OSCAL export: emit OSCAL 1.1.2 from the controls catalog + one scorecard.

Three machine-readable documents, so the catalog and an assessment run are
consumable by GRC tooling, not only by humans:

  oscal/pramana-controls.oscal.json            the 43 controls AS an OSCAL catalog
                                               (19 capability areas -> groups).
  oscal/pramana-assessment-plan.oscal.json     scopes the machine-checkable controls;
                                               the no-SSP simplification is disclosed in
                                               import-ssp remarks, not hidden.
  oscal/pramana-assessment-results.oscal.json  the result of assessing one evidence
                                               bundle: observations, findings and risks,
                                               linked end to end.

Design, following the portfolio's oscal-bindings discipline:
  * Deterministic. UUIDs are uuid5(fixed namespace, stable key) and the build clock is
    fixed, so every emitted file is byte-reproducible. The assessment run's own clock
    (result.start, observation.collected) is the bundle's frozen assessment_date.
  * Single source of truth. Verdicts come from tools/assess.py (the deterministic
    assessor); this module never re-derives a pass or fail. The catalog is the source
    for the control text and mappings.
  * Honest coverage. Findings are emitted only for controls this build machine-checks.
    The remaining catalog controls are disclosed in the plan and result, never marked
    satisfied. Compensating (friction) controls are recorded as observations and
    credited nowhere, exactly as the scorecard treats them.
  * Dependency-light. PyYAML to read the catalog; stdlib otherwise. No LLM, no network.

Usage:
    python3 tools/oscal_export.py                  # export the default bundle
    python3 tools/oscal_export.py <bundle_dir>     # export a specific bundle
    python3 tools/oscal_export.py --check          # build + validate (needs jsonschema)
"""
from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is required: pip install pyyaml. This tool installs nothing on its own.")

sys.path.insert(0, str(Path(__file__).resolve().parent))
import assess as A  # noqa: E402  (reuse the deterministic assessor as the verdict source)

ROOT = Path(__file__).resolve().parent.parent
BUNDLES = ROOT / "demo" / "bundles"
OUT = ROOT / "oscal"
DEFAULT_BUNDLE = "01-foundation-clean"

# Fixed namespace -> deterministic uuid5. Distinct from any other repo's namespace so
# Pramana's OSCAL ids never collide with the hub's. The build clock is fixed too, so
# regeneration is byte-identical; only the assessment run's own clock is data-driven.
NS = uuid.UUID("c3f1a2d4-5b6e-4c7a-8d9e-0f1a2b3c4d5e")
BUILD_TS = "2026-12-02T00:00:00Z"
OSCAL_VERSION = "1.1.2"

# scorecard control status -> OSCAL finding objective state
_SATISFIED = "satisfied"
_NOT_SATISFIED = "not-satisfied"


def uid(key: str) -> str:
    return str(uuid.uuid5(NS, key))


def _meta(title: str) -> dict:
    return {"title": title, "last-modified": BUILD_TS, "version": "1.0", "oscal-version": OSCAL_VERSION}


def _slug(text: str) -> str:
    return text.strip().lower().replace(" ", "-")


def _ctrl_oscal_id(cid: str) -> str:
    return cid.lower()


def _stmt_id(cid: str) -> str:
    return _ctrl_oscal_id(cid) + "_stmt"


def _as_dt(date_str: str | None) -> str:
    """A bundle assessment_date (YYYY-MM-DD) as an OSCAL dateTime; fall back to the build clock."""
    if not date_str:
        return BUILD_TS
    s = str(date_str)
    return s if "T" in s else f"{s}T00:00:00Z"


# ── OSCAL catalog ────────────────────────────────────────────────────────────────
def build_catalog(catalog: dict) -> dict:
    """The 43 controls as an OSCAL catalog. Capability areas become groups in
    first-appearance order; each control carries its tier/strength/check/role, its
    guideline and threat crosswalks, and its guide anchor as props, with the
    objective as a statement part and each assessment-requirement as an
    assessment-objective part."""
    groups: list = []
    index: dict = {}  # area -> group dict, to preserve first-seen order
    for c in catalog["controls"]:
        area = c["group"]
        grp = index.get(area)
        if grp is None:
            grp = {"id": _slug(area), "title": area, "controls": []}
            index[area] = grp
            groups.append(grp)

        props: list = [
            {"name": "pramana-control-id", "value": c["id"], "class": "pramana"},
            {"name": "tier", "value": c["tier"], "class": "pramana-tier"},
            {"name": "strength", "value": c["strength"], "class": "pramana-strength"},
            {"name": "check", "value": c.get("check", ""), "class": "pramana-check"},
            {"name": "role", "value": c.get("role", "requirement"), "class": "pramana-role"},
        ]
        for grp_kind, grp_class in (("guidelines", "guideline"), ("threats", "threat")):
            for mg in c.get(grp_kind, []) or []:
                scheme = _slug(mg["reference-id"])
                for e in mg.get("entries", []) or []:
                    p = {"name": scheme, "value": e["reference-id"], "class": grp_class}
                    if e.get("remarks"):
                        p["remarks"] = e["remarks"]
                    props.append(p)
                if mg.get("verified_by") and mg.get("verified_on"):
                    props.append({"name": "crosswalk-verified-by", "value": mg["verified_by"],
                                  "class": scheme, "remarks": f"verified on {mg['verified_on']}"})
        src = c.get("source", {}) or {}
        if src.get("guide"):
            props.append({"name": "source-guide", "value": src["guide"], "class": "source"})
        if src.get("anchor"):
            props.append({"name": "source-anchor", "value": src["anchor"], "class": "source"})
        if src.get("note"):
            props.append({"name": "source-note", "value": src["note"], "class": "source"})

        parts: list = [{"id": _stmt_id(c["id"]), "name": "statement", "prose": c["objective"]}]
        for ar in c.get("assessment-requirements", []) or []:
            ar_part = {"id": ar["id"].lower(), "name": "assessment-objective", "prose": ar["text"]}
            tlps = ar.get("applicability", []) or []
            if tlps:
                ar_part["props"] = [{"name": "applicability", "value": t, "class": "tlp"} for t in tlps]
            parts.append(ar_part)

        grp["controls"].append({
            "id": _ctrl_oscal_id(c["id"]),
            "title": c["title"],
            "props": props,
            "parts": parts,
        })

    return {"catalog": {
        "uuid": uid("catalog"),
        "metadata": _meta("Pramana - Zero Trust agent controls (OSCAL catalog)"),
        "groups": groups,
    }}


# ── scorecard projection: which machine-checked controls, and how they landed ──────
def _assessed_controls(scorecard: dict) -> list[dict]:
    """Flatten the scorecard to one row per machine-checked control, in catalog order
    within each area. Each row: {cid, tier, strength, role, status, reason}."""
    rows: list = []
    for area, av in scorecard["areas"].items():
        for cid, c in av["controls"].items():
            rows.append({"cid": cid, "area": area, "tier": c["tier"], "strength": c["strength"],
                         "role": c.get("role", "requirement"), "status": c["status"],
                         "reason": c.get("reason", ""), "evidence_type": c.get("evidence_type", "")})
    rows.sort(key=lambda r: r["cid"])
    return rows


def _requirement_state(status: str) -> str:
    return _SATISFIED if status == "pass" else _NOT_SATISFIED


# ── OSCAL assessment-plan ──────────────────────────────────────────────────────────
def build_assessment_plan(catalog: dict, scorecard: dict, bundle_name: str) -> dict:
    rows = _assessed_controls(scorecard)
    reviewed = sorted(_ctrl_oscal_id(r["cid"]) for r in rows if r["role"] == "requirement")
    cov = scorecard.get("catalog_coverage", {})
    n_defined = cov.get("controls_defined", len(catalog["controls"]))
    n_build = cov.get("machine_checked", len(reviewed))
    n_reviewed = len(reviewed)
    return {"assessment-plan": {
        "uuid": uid(f"assessment-plan:{bundle_name}"),
        "metadata": _meta(f"Pramana - Assessment Plan ({bundle_name})"),
        "import-ssp": {
            "href": "#no-ssp-demonstrator",
            "remarks": (
                "This demonstrator assesses a synthetic evidence bundle and has no System "
                "Security Plan; the import-ssp requirement is satisfied structurally and "
                "disclosed here rather than pointed at a fabricated SSP. A production run "
                "would reference the agent deployment's SSP."
            ),
        },
        "reviewed-controls": {"control-selections": [{
            "description": (
                f"The {n_reviewed} requirement controls reviewed in this run. This build "
                f"implements automated checks for {n_build} of {n_defined} catalog controls; "
                f"the remaining {n_defined - n_build} are catalog-defined and awaiting a "
                f"automated check or a signed attestation. Compensating controls, where present, are "
                f"recorded in the results rather than reviewed as requirement objectives."
            ),
            "include-controls": [{"control-id": cid} for cid in reviewed],
        }]},
    }}


# ── OSCAL assessment-results ───────────────────────────────────────────────────────
def build_assessment_results(catalog: dict, scorecard: dict, bundle_name: str,
                             assessment_date: str | None) -> dict:
    rows = _assessed_controls(scorecard)
    titles = {c["id"]: c["title"] for c in catalog["controls"]}
    first_ar = {c["id"]: (c.get("assessment-requirements") or [{}])[0].get("id", "")
                for c in catalog["controls"]}
    run_ts = _as_dt(assessment_date)

    observations: list = []
    findings: list = []
    risks: list = []

    for r in rows:
        cid = r["cid"]
        obs_uuid = uid(f"obs:{bundle_name}:{cid}")
        reason = r["reason"] or "see scorecard"
        observations.append({
            "uuid": obs_uuid,
            "title": f"{cid} - {r['status']}",
            "description": (
                f"{titles.get(cid, cid)}: {reason} "
                f"(deterministic check over the synthetic '{bundle_name}' evidence bundle; "
                f"evidence type {r.get('evidence_type') or 'config'})."
            ),
            "props": [
                {"name": "assessed-control", "value": cid, "class": "pramana"},
                {"name": "status", "value": r["status"], "class": "pramana"},
            ],
            "methods": ["TEST"],
            "collected": run_ts,
        })

        if r["role"] == "compensating":
            # Recorded, credited nowhere - not a requirement objective, so no finding.
            continue

        state = _requirement_state(r["status"])
        finding = {
            "uuid": uid(f"finding:{bundle_name}:{cid}"),
            "title": f"{cid} in {bundle_name}",
            "description": titles.get(cid, cid),
            "target": {
                "type": "objective-id",
                "target-id": _stmt_id(cid),
                "status": {"state": state},
            },
            "related-observations": [{"observation-uuid": obs_uuid}],
        }
        if state == _NOT_SATISFIED:
            risk_uuid = uid(f"risk:{bundle_name}:{cid}")
            gap = ("evidence present but the control's assertion fails"
                   if r["status"] == "fail"
                   else "the deployment says so and nobody the assessor trusts vouches for it"
                   if r["status"] == "declared"
                   else "no evidence supplied; the control is unverified")
            risks.append({
                "uuid": risk_uuid,
                "title": f"{cid} not satisfied ({bundle_name})",
                "description": titles.get(cid, cid),
                "statement": f"{titles.get(cid, cid)} - {gap}.",
                "props": [{"name": "pramana-status", "value": r["status"], "class": "pramana"},
                          {"name": "tier", "value": r["tier"], "class": "pramana-tier"}],
                "status": "open",
                "remediations": [{
                    "uuid": uid(f"rem:{bundle_name}:{cid}"),
                    "lifecycle": "planned",
                    "title": f"Satisfy {cid}",
                    "description": (
                        f"Supply the evidence or implement the control so that "
                        f"{first_ar.get(cid, cid + '.AR01')} is met and the objective is satisfied."
                    ),
                }],
            })
            finding["related-risks"] = [{"risk-uuid": risk_uuid}]
        findings.append(finding)

    # Result-level posture props, mirroring the scorecard (reporting only, never a gate).
    cov = scorecard.get("catalog_coverage", {})
    result_props: list = [
        {"name": "overall-rating", "value": scorecard["overall_rating"], "class": "pramana-posture"},
        {"name": "controls-defined", "value": str(cov.get("controls_defined", len(catalog["controls"]))),
         "class": "pramana-posture"},
        {"name": "build-machine-checks", "value": str(cov.get("machine_checked", 0)),
         "class": "pramana-posture"},
        {"name": "requirement-controls-reviewed", "value": str(len(findings)),
         "class": "pramana-posture"},
    ]
    for area in sorted(scorecard["areas"]):
        result_props.append({"name": "area-rating", "value": f"{area}: {scorecard['areas'][area]['rating']}",
                             "class": "pramana-posture"})
    for comp in scorecard.get("compensating_controls", []) or []:
        result_props.append({"name": "compensating-control", "value": comp["control"],
                             "class": "pramana-posture", "remarks": "recorded; credited toward no barrier requirement"})
    for fs in scorecard.get("friction_substitutions", []) or []:
        result_props.append({"name": "friction-not-credited", "value": fs["area"], "class": "pramana-posture",
                             "remarks": f"friction offered for {', '.join(fs['standing_in_for'])}; not credited"})

    reviewed = sorted(_ctrl_oscal_id(r["cid"]) for r in rows if r["role"] == "requirement")
    n_defined = cov.get("controls_defined", len(catalog["controls"]))
    n_build = cov.get("machine_checked", len(reviewed))
    n_reviewed = len(reviewed)

    return {"assessment-results": {
        "uuid": uid(f"assessment-results:{bundle_name}"),
        "metadata": _meta(f"Pramana - Assessment Results ({bundle_name})"),
        "import-ap": {"href": "pramana-assessment-plan.oscal.json"},
        "results": [{
            "uuid": uid(f"result:{bundle_name}"),
            "title": f"Pramana assessment of {bundle_name}",
            "description": (
                f"Deterministic Zero Trust maturity assessment of the synthetic '{bundle_name}' "
                f"evidence bundle. Overall rating: {scorecard['overall_rating']}. "
                f"{n_reviewed} requirement controls were machine-reviewed ({n_build} of "
                f"{n_defined} catalog controls carry an automated check in this build); the rest "
                f"are catalog-defined and out of this automated run's scope (neither pass nor "
                f"fail). All input is synthetic and disclosed as such."
            ),
            "start": run_ts,
            "reviewed-controls": {"control-selections": [{
                "description": "The machine-checked requirement controls assessed in this run.",
                "include-controls": [{"control-id": cid} for cid in reviewed],
            }]},
            "props": result_props,
            "observations": observations,
            "risks": risks,
            "findings": findings,
        }],
    }}


# ── build + write ──────────────────────────────────────────────────────────────────
def build_all(bundle_name: str = DEFAULT_BUNDLE) -> dict[str, dict]:
    """Build the three OSCAL documents for one bundle, in memory. No files written."""
    catalog = A.load_catalog()
    bundle_dir = BUNDLES / bundle_name
    name, ctx = A.load_bundle(bundle_dir)
    scorecard = A.assess(catalog, name, ctx, A.S.load_policy(A.DEMO_POLICY))
    adate = str(ctx.assessment_date) if ctx.assessment_date else None
    return {
        "pramana-controls.oscal.json": build_catalog(catalog),
        "pramana-assessment-plan.oscal.json": build_assessment_plan(catalog, scorecard, name),
        "pramana-assessment-results.oscal.json":
            build_assessment_results(catalog, scorecard, name, adate),
    }


def _dumps(doc: dict) -> str:
    return json.dumps(doc, indent=2, sort_keys=False) + "\n"


def write_all(bundle_name: str = DEFAULT_BUNDLE) -> dict[str, Path]:
    OUT.mkdir(exist_ok=True)
    docs = build_all(bundle_name)
    paths: dict = {}
    for fname, doc in docs.items():
        p = OUT / fname
        p.write_text(_dumps(doc), encoding="utf-8")
        paths[fname] = p
    return paths


def main(argv: list) -> int:
    if len(argv) > 1 and argv[1] == "--check":
        try:
            from oscal_validate import validate_all  # noqa: PLC0415
        except ImportError:
            sys.exit("oscal_validate.py not found next to oscal_export.py")
        return validate_all(argv[2] if len(argv) > 2 else DEFAULT_BUNDLE)
    bundle_name = argv[1] if len(argv) > 1 else DEFAULT_BUNDLE
    paths = write_all(bundle_name)
    catalog = A.load_catalog()
    docs = build_all(bundle_name)
    cat = docs["pramana-controls.oscal.json"]["catalog"]
    n_ctrl = sum(len(g["controls"]) for g in cat["groups"])
    res = docs["pramana-assessment-results.oscal.json"]["assessment-results"]["results"][0]
    print(f"Pramana OSCAL export ({bundle_name})")
    for fname, p in paths.items():
        print(f"  wrote {p.relative_to(ROOT).as_posix()}")
    print(f"  catalog: {n_ctrl} controls in {len(cat['groups'])} groups")
    print(f"  results: {len(res['findings'])} findings, {len(res['risks'])} risks, "
          f"{len(res['observations'])} observations; overall "
          f"{[p['value'] for p in res['props'] if p['name'] == 'overall-rating'][0]}")
    _ = catalog
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
