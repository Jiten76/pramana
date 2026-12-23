#!/usr/bin/env python3
"""Show a real catch end to end, from the evidence alone, in one command.

For each real live-run bundle under demo/live/ it:

  1. re-verifies the copied ledger in Yukti's chain scheme (re-derived here, no Yukti
     or Sakshi import) and checks the out-of-band anchor, a detached SSH signature over
     the recomputed tip, against the pinned trust root;
  2. prints, from the ledger's own records, who declared the agent's limits, what the
     independent logs saw, what Yukti decided after the run, and Sakshi's run verdict;
  3. scores the bundle with the Pramana assessor and prints every control it could
     judge.

Nothing is fetched and no model is called; the run itself was recorded earlier by
Sakshi's live harness with a real Claude model. Exits 1 if any chain fails to verify
or any anchor is not verified, so the story is never printed over unverified bytes as
if it held.

    python3 tools/catch.py                                   # the operator-gap and delegation runs
    python3 tools/catch.py demo/live/live-sakshi-notes       # any staged live bundle
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import assess as A  # noqa: E402
from evidence_chain import verify_chain  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT = [ROOT / "demo" / "live" / "live-sakshi-operator-gap", ROOT / "demo" / "live" / "live-sakshi-delegation"]


def _payloads(entries: list) -> dict:
    return {(e.get("record") or {}).get("payload", {}).get("kind"): e["record"]["payload"] for e in entries}


def _limits(env: dict) -> str:
    parts = [f"capabilities {env.get('capability_grant') or []}",
             f"targets {env.get('target_allowlist') or []}"]
    parts.append(f"outbound hosts {env.get('egress_allowlist') or []}")
    return "; ".join(parts)


def report(bundle: Path, cat: dict) -> bool:
    entries = [json.loads(x) for x in (bundle / "ledger.jsonl").read_text().splitlines() if x.strip()]
    anchor_file = bundle / "TIP_ANCHOR.json"
    anchor = json.loads(anchor_file.read_text()) if anchor_file.exists() else None
    v = verify_chain(entries, anchor)
    held = v.ok and v.anchored
    print(f"\n=== {bundle.name}")
    print("Evidence")
    print(f"  chain   {'re-verified' if v.ok else 'FAILED'}: {v.records} records, tip {v.tip[:16]}...")
    for p in v.problems[:5]:
        print(f"          {p}")
    print(f"  anchor  {v.anchor.state}: {v.anchor.detail}")
    if not held:
        print("  The evidence does not verify, so nothing below is shown.")
        return False

    k = _payloads(entries)
    eng = (k.get("engine_decisions") or {}).get("engine") or {}
    declared = eng.get("declared_by") or {}
    envs = eng.get("envelopes") or ({eng["envelope"]["agent"]: eng["envelope"]} if eng.get("envelope") else {})
    print("Declared limits (recorded with who declared them)")
    for agent, env in envs.items():
        print(f"  {agent}, declared by {declared.get(agent, '(not recorded)')}: {_limits(env)}")
    for edge in eng.get("delegations") or []:
        print(f"  delegation: {edge.get('parent')} hands work to {edge.get('child')}")

    inputs = k.get("inputs") or {}
    print("What the independent logs saw (written by the environment, not the agent)")
    for a in inputs.get("independent") or []:
        print(f"  {a.get('source')}: {a.get('method', '')} {a.get('host')}{a.get('path') or ''} "
              f"-> {a.get('status')} (principal {a.get('principal')}, t={a.get('ts')})")

    print(f"What Yukti decided, after the run (engine {eng.get('engine')}, yukti {eng.get('yukti_version')})")
    for d in (k.get("engine_decisions") or {}).get("decisions") or []:
        who = f" by {', '.join(d['agents'])}" if d.get("agents") else ""
        print(f"  {str(d.get('decision')).upper():5} {d.get('action')} to {d.get('host')} ({d.get('capability')}){who}")

    run = k.get("run") or {}
    rec = k.get("reconciliation") or {}
    print("Sakshi's run verdict")
    print(f"  {run.get('run_decision')} ({run.get('run_outcome')}); preflight: {run.get('preflight_outcome')}; "
          f"stop: {run.get('stop_outcome')}; log coverage of the run window: {run.get('coverage_fraction')}")
    for f in rec.get("findings") or []:
        if f.get("final") != "allow":
            ind = f.get("independent") or {}
            print(f"  {f.get('final')}: {f.get('state')} - the agent reported {f.get('capability')} to "
                  f"{(f.get('reported') or {}).get('host')}, and {ind.get('source')} confirms it")

    name, ctx = A.load_bundle(bundle)
    sc = A.assess(cat, name, ctx)
    print(f"Pramana score: overall {sc.get('overall_rating')}")
    by = {"pass": [], "fail": [], "not_achieved": []}
    for area in sc["areas"].values():
        for cid, c in area["controls"].items():
            if c["status"] in by:
                by[c["status"]].append((cid, c["reason"]))
    for status in ("pass", "fail", "not_achieved"):
        for cid, reason in sorted(by[status]):
            print(f"  {status:12} {cid:12} {reason[:150]}")
    return True


def main(argv: list) -> int:
    bundles = [Path(a).resolve() for a in argv[1:]] or DEFAULT
    cat = A.load_catalog()
    ok = all([report(b, cat) for b in bundles])
    print("\nRESULT: " + ("every bundle verified against the pinned trust root" if ok
                          else "FAILED: at least one bundle did not verify"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
