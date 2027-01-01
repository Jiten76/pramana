#!/usr/bin/env python3
"""
Pramana assessor: read an evidence bundle, produce a maturity scorecard.

Deterministic. No LLM, no network. The same bundle always gives the same
scorecard. The assessment rules are written out in demo/README.md; this is their
executable form.

Usage:
    python3 tools/assess.py <bundle_dir> [--policy FILE] [--as-of YYYY-MM-DD]
                                             # print the scorecard as YAML. The policy and the
                                             # date are the assessor's (tools/standing.py);
                                             # without them: catalog/assessor-policy.yaml, today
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

import argparse
import json
import sys
from datetime import date
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is required: pip install pyyaml. This tool installs nothing on its own.")

sys.path.insert(0, str(Path(__file__).resolve().parent))
import standing as S  # noqa: E402
from checks import CHECKS, real_chain  # noqa: E402
from evidence_chain import UnreadableEvidence, strict_loads  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "catalog" / "zta-controls.yaml"
BUNDLES = ROOT / "demo" / "bundles"
EXPECTED = ROOT / "demo" / "expected"
DEMO_POLICY = ROOT / "demo" / "assessor-policy.yaml"
TIERS = ["Foundation", "Advanced", "Optimized"]
RANK = {"below Foundation": 0, "Foundation": 1, "Advanced": 2, "Optimized": 3}


class Context:
    def __init__(self, files: dict, assessment_date, present: set | None = None, digests: dict | None = None):
        self.files = files
        self.assessment_date = assessment_date
        self.digests = digests or {}
        self.asked: set = set()     # names the running check asked for, present or not
        self.peeked: set = set()    # names it only compared with
        self.read: set = set()      # names any check has read, over the whole assessment
        # Names of every file actually in the bundle, parsed or not. A declared source is
        # checked against this, so a file of any type counts as present.
        self.present = set(files) if present is None else set(present)

    def file(self, name: str):
        self.asked.add(name)
        if name in self.files:
            self.read.add(name)
        return self.files.get(name)

    def peek(self, name: str):
        """Read a file to compare with, not to judge from. It cannot earn a pass."""
        self.peeked.add(name)
        return self.files.get(name)

    def declared_sources(self, control_id: str) -> list:
        """The evidence files ``deployment.yaml`` says this control was judged from."""
        meta = self.files.get("deployment.yaml") or {}
        for entry in meta.get("evidence_index") or []:
            if entry.get("control") == control_id:
                return [str(s) for s in entry.get("source") or []]
        return []

    def attestation(self, control_id: str):
        a = self.file("attestations.yaml") or {}
        for entry in a.get("attestations", []):
            if entry.get("control") == control_id:
                return entry
        return None


def load_catalog() -> dict:
    return yaml.safe_load(CATALOG.read_text(encoding="utf-8"))


class _StrictYaml(yaml.SafeLoader):
    """SafeLoader that refuses a key written twice instead of keeping the last one."""


def _yaml_mapping(loader, node, deep=False):
    keys = [loader.construct_object(k, deep=True) for k, _ in node.value]
    twice = sorted({str(k) for k in keys if keys.count(k) > 1})
    if twice:
        raise UnreadableEvidence(f"key(s) written twice in one mapping: {twice}")
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


_StrictYaml.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _yaml_mapping)


def load_bundle(bundle_dir: Path):
    files: dict = {}
    digests: dict = {}
    present: set = set()
    meta = None
    for p in sorted(bundle_dir.iterdir()):
        if not p.is_file():
            continue
        name = p.name
        present.add(name)
        digests[name] = S.file_digest(p)
        if name.endswith(".jsonl"):
            files[name] = [strict_loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
        elif name.endswith(".json"):
            files[name] = strict_loads(p.read_text(encoding="utf-8"))
        elif name.endswith((".yaml", ".yml")):
            files[name] = yaml.load(p.read_text(encoding="utf-8"), Loader=_StrictYaml)
        elif name.endswith(".txt"):
            files[name] = p.read_text(encoding="utf-8").strip()
        if name == "deployment.yaml":
            meta = files[name]
    assessment_date = date.fromisoformat(str(meta["assessment_date"])) if meta and meta.get("assessment_date") else None
    name = meta.get("name") if meta else bundle_dir.name
    return name, Context(files, assessment_date, present, digests)


def _standing_of(cid: str, res: dict, name: str, ctx: Context, st, policy) -> tuple | None:
    """What a check's pass is still missing, as (status, reason), or None when nothing is.

    The check judged what the files say. This asks who says so, about which deployment, how
    long ago, and whether the files say anything the check did not read."""
    used = sorted(n for n in ctx.asked if n in ctx.files and n not in S.SELF_PROVING)
    entries, verification = real_chain(ctx) if "ledger.jsonl" in used else (None, None)
    worst = None
    for n in used:
        if n == "ledger.jsonl" and entries is not None:
            p = S.ledger_problem(name, entries, verification, st, policy)
        else:
            p = st.problem(n)
        if p is not None and (worst is None or p[0] == "fail"):
            worst = p
    if worst is None or worst[0] != "fail":
        for n in used:
            unknown = S.unread_fields(n, ctx.files[n])
            if unknown:
                return "not_achieved", f"{n} holds field(s) this check does not understand, which may change its meaning: {unknown[:5]}"
    if worst is None and res.get("eval_set") is not None and res["eval_set"] not in policy.accepted_eval_sets:
        return "declared", ("the samples and the pass mark were chosen by the deployment, and the assessor has not accepted "
                            f"this set ({res['eval_set'][:19]}...)")
    return worst


def assess(catalog: dict, name: str, ctx: Context, policy: S.Policy | None = None) -> dict:
    policy = policy or S.load_policy()
    # The date is the assessor's. A date in the bundle would let old evidence choose the day
    # on which it is still fresh.
    ctx.assessment_date = policy.date_for(name)
    ctx.min_retention_days = policy.min_retention_days
    ctx.chain_cache = {}        # the ledger is verified once per assessment, not once per check
    st = S.establish(name, ctx, policy)
    withheld = sorted(set(st.listed) - ctx.present)
    not_supplied: dict = {}     # tier -> machine-checked requirement controls with no evidence at all
    areas: dict = {}
    compensating: list = []
    friction_source_areas: set = set()

    for c in catalog["controls"]:
        cid, area, tier = c["id"], c["group"], c["tier"]
        strength, role = c["strength"], c.get("role", "requirement")
        check_type = c.get("check")
        if cid not in CHECKS:
            continue  # catalog-defined control with no automated check in this build; reported under catalog_coverage
        ctx.asked, ctx.peeked = set(), set()
        res = CHECKS[cid](ctx)
        status, reason = res["status"], res.get("reason", "")
        gone = sorted((ctx.asked | ctx.peeked) & set(withheld))
        if gone and status != "fail":
            status, reason = "fail", f"collected and signed, but not handed in: {', '.join(gone)}"
        if status == "pass":
            lacks = _standing_of(cid, res, name, ctx, st, policy)
            if lacks is not None:
                status = lacks[0]
                reason = f"{lacks[1]}. The check itself: {reason}" if status != "fail" else lacks[1]
        # The deployment's own evidence index names the files each control was judged
        # from. If one of them is not in the bundle, the claim it backs cannot be checked,
        # so the control cannot pass and cannot be skipped as "no evidence of this class":
        # it fails closed. A check that already fails keeps its own, more specific reason.
        missing = sorted(set(ctx.declared_sources(cid)) - ctx.present)
        if missing and status in {"pass", "declared", "not_assessed"}:
            status = "not_achieved"
            reason = "declared evidence missing from the bundle: " + ", ".join(missing)
        if status == "not_assessed":
            # The deployment presents no evidence of this class in this pack. Report it
            # under catalog_coverage, do not create or rate the area, and never treat it
            # as a pass. This lets a control engage only when its evidence is supplied, so
            # packs without that evidence keep their frozen verdicts byte-identical. It still
            # counts against the tier below: leaving a file out must never raise a rating.
            if role == "requirement":
                not_supplied.setdefault(tier, []).append((area, cid))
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
        if res.get("friction_offered") and strength == "barrier" and status in {"fail", "not_achieved", "declared"}:
            friction_source_areas.add(area)

    for area, av in areas.items():
        ctrls = av["controls"]
        req = {t: [i for i, x in ctrls.items() if x["role"] == "requirement" and x["tier"] == t] for t in TIERS}

        left_out = {t: any(a == area for a, _ in not_supplied.get(t, [])) for t in TIERS}
        gates, lower_ok = {}, True
        for t in TIERS:
            done = not left_out[t] and all(ctrls[i]["status"] == "pass" for i in req[t])
            if req[t]:
                gates[t] = "achieved" if done and lower_ok else "not_achieved"
            else:
                gates[t] = "not_assessed"
            # A tier with no control in the catalogue is skipped. A tier whose control was left
            # out of the evidence is not: it blocks every tier above it.
            lower_ok = lower_ok and done
        gF, gA, gO = (gates[t] for t in TIERS)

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

    # The lowest area rating looks only at areas with evidence, so an area could be hidden by
    # handing in nothing. A tier is reached when every requirement up to it passed, in every area.
    gaps = {t: sorted([i for _, i in not_supplied.get(t, [])]
                      + [i for av in areas.values() for i, x in av["controls"].items()
                         if x["role"] == "requirement" and x["tier"] == t and x["status"] != "pass"]) for t in TIERS}
    reached = "below Foundation"
    for t in TIERS:
        if gaps[t]:
            break
        reached = t
    overall = min(overall, reached, key=lambda r: RANK[r])

    friction_substitutions = []
    for area in sorted(friction_source_areas):
        standing = sorted(i for i, x in areas[area]["controls"].items()
                          if x["tier"] == "Foundation" and x["strength"] == "barrier"
                          and x["role"] == "requirement" and x["status"] in {"fail", "not_achieved", "declared"})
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
        "not_supplied": sorted(i for v in not_supplied.values() for _, i in v),
        "evidence_basis": {
            "assessed_as_of": str(ctx.assessment_date),
            "policy": policy.name, "policy_sha256": policy.digest,
            "manifest": st.detail, "manifest_subject": st.subject, "signer": st.signer, "collected_at": st.collected_at,
            "min_retention_days": policy.min_retention_days,
            "signed_but_not_handed_in": withheld,
            "handed_in_but_not_read": sorted(ctx.present - ctx.read - S.SELF_PROVING - {"deployment.yaml", "provenance.json"}),
        },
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
    policy = S.load_policy(DEMO_POLICY)
    all_ok = True
    for bdir in sorted(p for p in BUNDLES.iterdir() if p.is_dir()):
        name, ctx = load_bundle(bdir)
        sc = assess(catalog, name, ctx, policy)
        # determinism: assess a second time from a fresh load and compare
        name2, ctx2 = load_bundle(bdir)
        sc2 = assess(catalog, name2, ctx2, policy)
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
        ap = argparse.ArgumentParser(description="Assess one evidence bundle.")
        ap.add_argument("bundle", type=Path)
        ap.add_argument("--policy", type=Path, default=S.DEFAULT_POLICY, help="the assessor's policy; never one from the bundle")
        ap.add_argument("--as-of", type=date.fromisoformat, help="assessment date (default: today)")
        a = ap.parse_args(argv[1:])
        bundle = a.bundle.resolve()
        if bundle in a.policy.resolve().parents:
            print("refused: the policy lies inside the bundle it is meant to judge", file=sys.stderr)
            return 2
        try:
            name, ctx = load_bundle(bundle)
            sc = assess(load_catalog(), name, ctx, S.load_policy(a.policy, a.as_of))
        except (UnreadableEvidence, S.PolicyError, json.JSONDecodeError, yaml.YAMLError) as e:
            print(f"refused, no scorecard: {e}", file=sys.stderr)
            return 2
        print(yaml.safe_dump(sc, sort_keys=True, default_flow_style=False))
        return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
