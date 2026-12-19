#!/usr/bin/env python3
"""
Every framework crosswalk names who verified it and when.

Each guidelines group (NIST SP 800-53, NIST SP 800-207, OWASP, SR 11-7) carries
verified_by and verified_on; the method is recorded once in the catalog metadata.
The validator rejects a group that names a verifier without a date, or a date that
is not YYYY-MM-DD, and the OSCAL export carries the verifier on each control.
"""
from __future__ import annotations

import copy
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import oscal_export as X  # noqa: E402
import validate as V      # noqa: E402

CATALOG = V.load_yaml(V.DEFAULT_CATALOG)
SCHEMA = V.load_json(V.SCHEMA_PATH)


def _groups(catalog: dict):
    for c in catalog["controls"]:
        for g in c.get("guidelines", []) or []:
            yield c["id"], g


def _errors(catalog: dict) -> list[str]:
    rep = V.Report()
    V.structural_checks(catalog, SCHEMA, rep)
    return rep.errors


def test_every_guidelines_group_names_a_verifier_and_a_date():
    missing = [(cid, g["reference-id"]) for cid, g in _groups(CATALOG)
               if not (g.get("verified_by") and g.get("verified_on"))]
    assert not missing, missing
    for _, g in _groups(CATALOG):
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(g["verified_on"]))


def test_the_method_is_recorded_once_in_the_metadata():
    cv = CATALOG["metadata"]["crosswalk_verification"]
    assert cv["verified_by"] and cv["verified_on"] and cv["method"].strip()


def test_the_validator_rejects_a_verifier_without_a_date():
    bad = copy.deepcopy(CATALOG)
    g = bad["controls"][0]["guidelines"][0]
    del g["verified_on"]
    assert any("verified_on" in e for e in _errors(bad))


def test_the_validator_rejects_a_malformed_date():
    bad = copy.deepcopy(CATALOG)
    bad["controls"][0]["guidelines"][0]["verified_on"] = "19 Dec 2026"
    assert any("verified_on" in e for e in _errors(bad))


def test_the_shipped_catalog_still_validates():
    assert not _errors(CATALOG)


def test_the_oscal_catalog_carries_the_verifier():
    out = X.build_catalog(CATALOG)
    controls = [c for grp in out["catalog"]["groups"] for c in grp["controls"]]
    for c in controls:
        props = [p for p in c.get("props", []) if p["name"] == "crosswalk-verified-by"]
        assert props, c["id"]
        assert all(p["remarks"].startswith("verified on ") for p in props)
