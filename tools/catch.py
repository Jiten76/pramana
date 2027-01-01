#!/usr/bin/env python3
"""Show a real catch end to end, from the evidence alone, in one command.

For each real live-run bundle under demo/live/ it:

  1. re-verifies the copied ledger in Yukti's chain scheme (re-derived here, no Yukti
     or Sakshi import) and checks the out-of-band anchor, a detached SSH signature over
     the recomputed tip, against the pinned trust root;
  2. prints, from the ledger's own records, who declared the agent's limits, what the
     independent logs saw, what Yukti decided and when it was asked, and Sakshi's run
     verdict. The pack's claim about when is checked against the log times;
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
from evidence_chain import strict_loads, verify_chain  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT = [ROOT / "demo" / "live" / "live-sakshi-operator-gap", ROOT / "demo" / "live" / "live-sakshi-delegation"]


def _payloads(entries: list) -> dict:
    return {(e.get("record") or {}).get("payload", {}).get("kind"): e["record"]["payload"] for e in entries}


def _limits(env: dict) -> str:
    parts = [f"capabilities {env.get('capability_grant') or []}",
             f"targets {env.get('target_allowlist') or []}"]
    parts.append(f"outbound hosts {env.get('egress_allowlist') or []}")
    return "; ".join(parts)


def _num(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def timing(decisions: list, logged: list) -> str:
    """Say when Yukti was asked, from the pack, and check it against the independent logs.

    The pack's own label is not taken on trust: "before each action" is only repeated when
    every logged action can be paired with its own earlier decision about the same host.
    A decision with no log entry (a hand-off, a deliverable) cannot be checked this way.
    """
    labels = {d.get("judged") for d in decisions}
    if labels == {None} or not decisions:
        return "the pack does not record when Yukti was asked"
    if labels == {"after_run"}:
        return "the pack records that Yukti was asked after the run"
    if labels != {"before_action"}:
        return f"the pack records mixed or unknown timing: {sorted(map(str, labels))}"
    unmatched = 0
    for host in {a.get("host") for a in logged}:
        seen = [a.get("ts") for a in logged if a.get("host") == host]
        asked = [d.get("ts") for d in decisions if d.get("host") == host]
        if not all(map(_num, seen + asked)):
            unmatched += len(seen)
            continue
        asked.sort()
        for i, t in enumerate(sorted(seen)):
            if i >= len(asked) or not asked[i] < t:
                unmatched += 1
    if unmatched:
        return (f"NOT SUPPORTED: the pack says before each action, but {unmatched} of {len(logged)} "
                "logged action(s) have no earlier decision")
    return (f"asked before each action, per the pack; {len(logged)} of {len(logged)} logged "
            "action(s) have an earlier decision")


def report(bundle: Path, cat: dict, policy) -> bool:
    entries = [strict_loads(x) for x in (bundle / "ledger.jsonl").read_text().splitlines() if x.strip()]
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

    decisions = (k.get("engine_decisions") or {}).get("decisions") or []
    print(f"What Yukti decided (engine {eng.get('engine')}, yukti {eng.get('yukti_version')})")
    print(f"  timing: {timing(decisions, inputs.get('independent') or [])}")
    clock = (eng.get("timing") or {}).get("ts_clock")
    if clock:
        print(f"  t is a {clock}")
    for d in decisions:
        who = f" by {', '.join(d['agents'])}" if d.get("agents") else ""
        print(f"  {str(d.get('decision')).upper():5} {d.get('action')} to {d.get('host')} ({d.get('capability')}){who}"
              + (f" (t={d['ts']})" if d.get("ts") is not None else ""))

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
    sc = A.assess(cat, name, ctx, policy)
    print(f"Pramana score: overall {sc.get('overall_rating')}")
    by = {"pass": [], "declared": [], "fail": [], "not_achieved": []}
    for area in sc["areas"].values():
        for cid, c in area["controls"].items():
            if c["status"] in by:
                by[c["status"]].append((cid, c["reason"]))
    for status in by:
        for cid, reason in sorted(by[status]):
            print(f"  {status:12} {cid:12} {reason[:150]}")
    return True


def main(argv: list) -> int:
    bundles = [Path(a).resolve() for a in argv[1:]] or DEFAULT
    # The demo policy says whose run each published tip is. A run it does not list is shown,
    # and its controls are scored `declared`, not `pass`.
    policy = A.S.load_policy(A.DEMO_POLICY)
    cat = A.load_catalog()
    ok = all([report(b, cat, policy) for b in bundles])
    print("\nRESULT: " + ("every bundle verified against the pinned trust root" if ok
                          else "FAILED: at least one bundle did not verify"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
