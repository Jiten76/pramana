#!/usr/bin/env python3
"""
Unit tests for the Enh 9 / Enh 12 deepening: machine-checks for
PRA.SC.CN01 (artifact digest pinning) and PRA.MEA.CN01 (second-line posture metrics).

Both checks ENGAGE ONLY when the pack supplies their evidence class
(artifact-manifest.json / posture-metrics.json). When that evidence is absent the
check returns `not_assessed`, which the assessor reports under catalog coverage and
never rates. That is what keeps the ten pre-dated demo baselines byte-identical
(asserted directly in test_frozen_baselines_byte_identical) while the controls still
engage on packs that do carry the evidence.

Runs under pytest (`python3 -m pytest tests/`) or standalone
(`python3 tests/test_supply_chain_and_posture.py`).
"""
from __future__ import annotations

import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import assess as A      # noqa: E402
import checks as C      # noqa: E402

AD = date(2026, 11, 23)
CATALOG = A.load_catalog()
GOOD_DIGEST = "sha256:" + "a" * 64


def ctx(files):
    return A.Context(files, AD)


# ---- PRA.SC.CN01: artifact digest pinning (Enh 9) -------------------------

def test_sc01_not_assessed_without_manifest():
    assert C.check_sc_01(ctx({}))["status"] == "not_assessed"


def test_sc01_all_pinned_passes():
    man = {
        "model": {"ref": "anthropic/claude", "digest": GOOD_DIGEST},
        "tools": [{"ref": "search", "digest": GOOD_DIGEST}],
        "mcp_servers": [{"ref": "files@sha256:" + "b" * 64}],   # in-ref digest, no digest field
    }
    assert C.check_sc_01(ctx({"artifact-manifest.json": man}))["status"] == "pass"


def test_sc01_missing_digest_fails():
    man = {"model": {"ref": "anthropic/claude"}}                # no digest, no in-ref pin
    r = C.check_sc_01(ctx({"artifact-manifest.json": man}))
    assert r["status"] == "fail" and "not digest-pinned" in r["reason"]


def test_sc01_mutable_tag_fails():
    man = {"model": {"ref": "anthropic/claude:latest", "digest": GOOD_DIGEST}}
    r = C.check_sc_01(ctx({"artifact-manifest.json": man}))
    assert r["status"] == "fail" and "mutable tag" in r["reason"]


def test_sc01_key_gateway_on_latest_fails_and_is_named():
    """KC6: a gateway that holds provider keys and resolves from :latest is a finding,
    even when the model next to it is digest-pinned."""
    man = {
        "model": {"ref": "models/agent-model", "digest": GOOD_DIGEST},
        "gateways": [{"ref": "ghcr.io/example/llm-key-gateway:latest", "holds_keys": True}],
    }
    r = C.check_sc_01(ctx({"artifact-manifest.json": man}))
    assert r["status"] == "fail"
    assert "key-holding gateway:ghcr.io/example/llm-key-gateway:latest" in r["reason"]
    assert "mutable tag" in r["reason"] and "not digest-pinned" in r["reason"]


def test_sc01_key_gateways_list_is_checked():
    man = {"model": {"ref": "m", "digest": GOOD_DIGEST},
           "key_gateways": [{"ref": "gw:1.4", "digest": GOOD_DIGEST}]}
    r = C.check_sc_01(ctx({"artifact-manifest.json": man}))
    assert r["status"] == "fail" and "key-holding gateway:gw:1.4" in r["reason"]


def test_sc01_gateway_in_both_lists_counted_once():
    man = {"model": {"ref": "m", "digest": GOOD_DIGEST},
           "gateways": [{"ref": "gw", "digest": GOOD_DIGEST}],
           "key_gateways": [{"ref": "gw", "digest": GOOD_DIGEST}]}
    r = C.check_sc_01(ctx({"artifact-manifest.json": man}))
    assert r["status"] == "pass" and r["reason"].startswith("all 2 ")


def test_sc01_pinned_key_gateway_passes():
    man = {"model": {"ref": "m", "digest": GOOD_DIGEST},
           "gateways": [{"ref": "ghcr.io/example/llm-key-gateway@sha256:" + "c" * 64, "holds_keys": True}]}
    assert C.check_sc_01(ctx({"artifact-manifest.json": man}))["status"] == "pass"


def test_sc01_gateway_only_manifest_is_assessed():
    man = {"gateways": [{"ref": "gw:latest"}]}
    assert C.check_sc_01(ctx({"artifact-manifest.json": man}))["status"] == "fail"


def test_sc01_malformed_in_ref_digest_fails_despite_a_valid_digest_field():
    """Outside review 2026-12-19: `gw:latest@sha256:bad` beside a valid `digest`
    passed, because the in-ref digest was taken on trust. The runtime resolves the
    ref, so a malformed in-ref digest is a finding."""
    man = {"key_gateways": [{"ref": "ghcr.io/org/gw:latest@sha256:bad", "digest": GOOD_DIGEST}]}
    r = C.check_sc_01(ctx({"artifact-manifest.json": man}))
    assert r["status"] == "fail" and "malformed in-ref digest" in r["reason"]


def test_sc01_disagreeing_digests_fail():
    man = {"model": {"ref": "m@sha256:" + "b" * 64, "digest": GOOD_DIGEST}}
    r = C.check_sc_01(ctx({"artifact-manifest.json": man}))
    assert r["status"] == "fail" and "disagree" in r["reason"]


def test_sc01_matching_in_ref_and_field_digests_pass():
    man = {"model": {"ref": "m:1.2@sha256:" + "a" * 64, "digest": GOOD_DIGEST}}
    assert C.check_sc_01(ctx({"artifact-manifest.json": man}))["status"] == "pass"


def test_sc01_empty_manifest_not_achieved():
    assert C.check_sc_01(ctx({"artifact-manifest.json": {}}))["status"] == "not_achieved"


# ---- PRA.MEA.CN01: second-line posture metrics (Enh 12) -------------------

def _good_metrics():
    return {
        "computed_from": {"ledger": "ledger.jsonl", "verdicts": 42},
        "gate_coverage": {"gated": 10, "total": 12},
        "dwell_time": {"samples": 7, "p50_seconds": 120, "p95_seconds": 900},
        "pass_rates_by_area": {"identity": 0.95, "permission model": 0.8},
    }


def test_mea01_not_assessed_without_metrics():
    assert C.check_mea_01(ctx({}))["status"] == "not_assessed"


def test_mea01_typed_in_metrics_never_pass():
    """This passed until 2026-12-30. The numbers are typed into a file, and nothing in the
    bundle lets Pramana compute them again."""
    assert C.check_mea_01(ctx({"posture-metrics.json": _good_metrics()}))["status"] == "not_achieved"


def test_mea01_missing_dwell_time_fails():
    m = _good_metrics(); del m["dwell_time"]
    r = C.check_mea_01(ctx({"posture-metrics.json": m}))
    assert r["status"] == "fail" and "dwell_time" in r["reason"]


def test_mea01_not_evidence_derived_fails():
    m = _good_metrics(); del m["computed_from"]
    r = C.check_mea_01(ctx({"posture-metrics.json": m}))
    assert r["status"] == "fail" and "evidence source" in r["reason"]


def test_mea01_bad_pass_rate_fails():
    m = _good_metrics(); m["pass_rates_by_area"] = {"identity": 1.5}
    assert C.check_mea_01(ctx({"posture-metrics.json": m}))["status"] == "fail"


# ---- engine integration + baseline preservation ---------------------------

def test_areas_engage_only_with_evidence():
    """A clean pack rates neither new area; add a good manifest + metrics and both
    areas rate, with no other area disturbed."""
    name, c = A.load_bundle(A.BUNDLES / "01-foundation-clean")
    base = A.assess(CATALOG, name, c, A.S.load_policy(A.DEMO_POLICY))
    assert "supply chain" not in base["areas"]
    assert "measurement" not in base["areas"]

    c.files["artifact-manifest.json"] = {"model": {"ref": "m", "digest": GOOD_DIGEST},
                                        "mcp_servers": [{"name": "docs-readonly", "digest": GOOD_DIGEST}]}
    c.files["posture-metrics.json"] = _good_metrics()
    sc = A.assess(CATALOG, name, c, A.S.load_policy(A.DEMO_POLICY))
    assert sc["areas"]["supply chain"]["controls"]["PRA.SC.CN01"]["status"] == "declared"   # not in the signed manifest
    assert sc["areas"]["supply chain"]["rating"] == "below Foundation"
    assert sc["areas"]["measurement"]["controls"]["PRA.MEA.CN01"]["status"] == "not_achieved"
    assert sc["areas"]["measurement"]["tier_gates"]["Advanced"] == "not_achieved"
    # coverage counts every registered check (12, six stage 2 evidence checks, 20 stage 3 config checks)
    assert sc["catalog_coverage"]["machine_checked"] == 38


def test_frozen_baselines_byte_identical():
    """The ten pre-dated baselines are untouched by the new checks: the verdict
    (machine_view) matches the frozen scorecard and neither new area appears."""
    import yaml
    # 11-config-clean and 12-config-evasions (stage 3) carry a manifest by design; they
    # are verified against their own frozen scorecards by assess --verify.
    predated = sorted(p for p in A.BUNDLES.iterdir() if p.is_dir() and not p.name.startswith(("11-", "12-")))
    assert len(predated) == 10
    for bdir in predated:
        name, c = A.load_bundle(bdir)
        sc = A.assess(CATALOG, name, c, A.S.load_policy(A.DEMO_POLICY))
        frozen = yaml.safe_load((A.EXPECTED / f"{name}.scorecard.yaml").read_text(encoding="utf-8"))
        assert A.machine_view(sc) == A.machine_view(frozen), name
        assert "supply chain" not in sc["areas"], name
        assert "measurement" not in sc["areas"], name


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print(f"  PASS {fn.__name__}")
        except Exception:
            failed += 1
            print(f"  FAIL {fn.__name__}")
            traceback.print_exc()
    print(f"{len(fns) - failed}/{len(fns)} passed")
    raise SystemExit(1 if failed else 0)
