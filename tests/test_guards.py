#!/usr/bin/env python3
"""One case for each refusal in the run-pack, identity, permission and logging checks and in
tools/standing.py: the smallest change that makes it speak, and the words only it uses.
tests/guard_sweep.py takes the refusals out one at a time and relies on this file."""
from __future__ import annotations

import copy
import json
import subprocess
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))

import assess as A                  # noqa: E402
import checks as C                  # noqa: E402
import evidence_chain as E          # noqa: E402
import semantic_sweep as W          # noqa: E402
import standing as S                # noqa: E402

BASE = W.start(ROOT / "demo" / "live" / "live-sakshi-delegation")
P, F, N = "pass", "fail", "not_achieved"
AGENT = "workload://corp/agent-7"


def _judge(cid: str, change) -> dict:
    f = copy.deepcopy(BASE)
    change(f)
    records = f.pop("records", None)
    if records is not None:
        f["ledger.jsonl"], _ = W.rechain(records)
    return C.CHECKS[cid](A.Context(f, date(2026, 12, 28)))


def at(name, *path, **kw):
    """Set fields in a file, or in a record of the run pack."""
    def go(f):
        d = f[name] if name in f else W.pay(f, name)
        for k in path:
            d = d[k]
        for k, v in kw.items():
            d.pop(k, None) if v is GONE else d.__setitem__(k, v)
    return go


GONE = object()


def whole(name, value):
    return lambda f: f.__setitem__(name, value)


def drop_record(kind):
    def go(f):
        f["records"] = [r for r in f["records"] if r["payload"]["kind"] != kind]
    return go


def scope(**kw):
    def go(f):
        for k, v in kw.items():
            W.set_scope(f, k, v)
    return go


def both(*changes):
    def go(f):
        for c in changes:
            c(f)
    return go


def decision(**kw):
    return lambda f: W.eng(f)["decisions"].append({**W.eng(f)["decisions"][-1], **kw})


def fixture_chain(*payloads):
    """A ledger in Pramana's own fixture format, in place of the run pack."""
    def go(f):
        del f["records"]
        prev, out = "0" * 64, []
        for p in payloads:
            h = W._h(prev + json.dumps(p, sort_keys=True, separators=(",", ":")))
            out.append({"prev_hash": prev, "entry_hash": h, "payload": p})
            prev = h
        f["ledger.jsonl"] = out
    return go


GRANT = {"event": "grant", "principal": "a", "grants": ["read"]}
HAND = {"event": "delegate", "parent": "a", "child": "b", "grants": ["read"]}
RECON = {"independent_source": "proxy", "action_log_ids": ["a"], "independent_ids": ["a"]}


def _broken(f):
    lines, _ = W.rechain(f.pop("records"))
    lines[1]["record"]["payload"]["outcome"] = "changed"
    return lines


def no_run(f):
    del f["records"]


def by_hand(**kw):
    return both(no_run, whole("reconciliation.json", {k: v for k, v in {**RECON, **kw}.items() if v is not GONE}))


CASES = [
    ("PRA.ID.CN03", at("attestations.yaml", "attestations", 0, review_interval_days="often"), N, "review_interval_days missing"),
    ("PRA.ID.CN03", both(whole("claim-mapping.json", {"entitlements_from_identity": True, "authz_reads_prompt_fields": False}),
                         whole("attestations.yaml", {"attestations": []})), N, "only states that the control is met"),
    ("PRA.ID.CN04", at("issuance-monitor.json", writer_principal="shared"), N, "independence not declared"),
    ("PRA.ID.CN04", at("issuance-monitor.json", flags=[]), N, "no deterministic rule set"),
    ("PRA.ID.CN04", at("issuance-monitor.json", window_days=0), N, "window (window_days) from 1"),
    ("PRA.ID.CN04", at("issuance-monitor.json", agent_principal="workload://corp/agent-9"), N, "no issuance event is about"),
    ("PRA.PM.CN01", at("claude-settings.json", "permissions", allow="Read(./src/**)"), F, "not a list of grants"),
    ("PRA.PM.CN01", at("mcp-allowlist.json", default="allow"), F, "MCP allowlist default"),
    ("PRA.PM.CN01", at("mcp-allowlist.json", servers="docs-readonly"), F, "does not list its servers"),
    ("PRA.PM.CN01", at("mcp-allowlist.json", servers=[{"name": "docs", "scope": "*"}]), F, "wildcard scope"),
    ("PRA.PM.CN02", at("engine_decisions", "engine", "envelopes", "notes-reader", identity_creation_allowed=True), F, "identity_creation_allowed"),
    ("PRA.PM.CN02", at("engine_decisions", "engine", "envelopes", **{"notes-reader": GONE}), F, "without both declared envelopes"),
    ("PRA.PM.CN02", decision(action="delegate", host="stranger", capability="delegate"), F, "declares no such delegation"),
    ("PRA.PM.CN02", at("run", run_id="other"), F, "contradicts itself"),
    ("PRA.PM.CN02", at("engine_decisions", "engine", delegations=[]), N, "carries no delegation edges"),
    ("PRA.PM.CN02", no_run, N, "no ledger evidence"),
    ("PRA.PM.CN02", fixture_chain(GRANT), N, "no delegation edges in ledger"),
    ("PRA.PM.CN02", fixture_chain(GRANT, HAND), P, "narrows"),
    ("PRA.PM.CN02", fixture_chain(GRANT, {**HAND, "grants": ["read", "admin"]}), F, "not held by parent"),
    ("PRA.LOG.CN01", whole("logstore.json", None), N, "declares no retention"),
    ("PRA.LOG.CN01", at("logstore.json", retention_days=300), F, "below the stated minimum"),
    ("PRA.LOG.CN01", at("logstore.json", agent_principal=None), N, "not declared; cannot assert writer"),
    ("PRA.LOG.CN02", at("records", 0, payload={}), N, "record nothing"),
    ("PRA.LOG.CN02", both(fixture_chain(GRANT), whole("redaction-config.json", {"redact_before_hash": False, "patterns": []})), F, "not applied before hashing"),
    ("PRA.LOG.CN03", drop_record("inputs"), N, "carries no reconciliation inputs"),
    ("PRA.LOG.CN03", drop_record("reconciliation"), N, "no reconciliation was performed"),
    ("PRA.LOG.CN03", at("inputs", reported=[]), N, "nothing was reconciled"),
    ("PRA.LOG.CN03", lambda f: W.pay(f, "inputs")["reported"].append({**W.pay(f, "inputs")["reported"][0], "path": "/made/up"}), F, "no independent corroboration"),
    ("PRA.LOG.CN03", at("inputs", "reported", 0, ts=None), N, "a call has no time"),
    ("PRA.LOG.CN03", at("reconciliation", "findings", 2, state="unreported"), F, "itself recorded action(s) as"),
    ("PRA.LOG.CN03", at("inputs", "coverage", window_end=None), N, "does not say which time"),
    ("PRA.LOG.CN03", at("inputs", "coverage", covered_intervals=[[1000.0, 1400.0], [1500.0, 2000.0]]), F, "gap in the window"),
    ("PRA.LOG.CN03", at("inputs", "scope", stop_time=1.0), F, "not the scope the inputs were judged against"),
    ("PRA.LOG.CN03", at("scope", scope_sha256="0" * 64), F, "hash it states"),
    ("PRA.LOG.CN03", lambda f: f["records"].append(copy.deepcopy(f["records"][-1])), F, "holds two"),
    ("PRA.LOG.CN03", lambda f: f["records"].append({**f["records"][-1], "payload": {"kind": "waiver"}}), F, "does not know"),
    ("PRA.LOG.CN03", by_hand(), P, "reconciles exactly"),
    ("PRA.LOG.CN03", by_hand(independent_source=GONE), N, "does not name an independent source"),
    ("PRA.LOG.CN03", by_hand(action_log_ids=[], independent_ids=[]), N, "no action on the independent side"),
    ("PRA.LOG.CN03", by_hand(action_log_ids=["a", "a"]), F, "more than once"),
    ("PRA.LOG.CN01", both(whole("logstore.json", None), lambda f: f.__setitem__("ledger.jsonl", _broken(f))), F, "ledger does not verify"),
    ("PRA.SC.CN01", whole("artifact-manifest.json", {"note": "none"}), N, "declares no model"),
    ("PRA.SC.CN01", at("artifact-manifest.json", mcp_servers=[]), F, "does not list"),
    ("PRA.MEA.CN01", at("posture-metrics.json", gate_coverage={"gated": 9, "total": 5}), F, "gate_coverage"),
    ("PRA.PS.CN01", drop_record("scope"), N, "no scope record"),
    ("PRA.PS.CN01", scope(target_allowlist=[], egress_allowlist=[]), N, "names no host"),
    ("PRA.PS.CN02", drop_record("scope"), N, "no scope record"),
    ("PRA.TR.CN01", both(drop_record("inputs"), drop_record("engine_decisions")), N, "no action records"),
    ("PRA.TR.CN01", scope(test_principal="user-A"), F, "was authorised for"),
    ("PRA.TR.CN02", both(drop_record("inputs"), drop_record("engine_decisions")), N, "no chain to reconstruct"),
    ("PRA.TR.CN02", decision(action="delegate", host="stranger", capability="delegate"), F, "no such hop"),
    ("PRA.OC.CN02", decision(host=None), F, "without its target"),
    ("PRA.OC.CN02", decision(decision=None), F, "no recorded verdict"),
    ("PRA.OC.CN02", decision(decision="ok"), F, "not one of the engine's"),
    ("PRA.RSP.CN02", drop_record("stop_verification"), N, "no stop-verification record"),
    ("PRA.RSP.CN02", at("stop_verification", detected_at=GONE), N, "without the two times"),
]


def test_the_base_passes() -> None:
    never = {"PRA.MEA.CN01", "PRA.LOG.CN02"}        # never, and not without a signature over the tip
    for cid in sorted({c for c, *_ in CASES} - never):
        r = _judge(cid, lambda f: None)
        assert r["status"] == P, (cid, r)


def test_each_refusal_speaks() -> None:
    for cid, change, status, words in CASES:
        r = _judge(cid, change)
        assert r["status"] == status and words in r["reason"], (cid, words, r)


def test_a_write_judged_beforehand_passes() -> None:
    import random
    r = _judge("PRA.OC.CN02", lambda f: W.add_call(f, random.Random(1), method="POST", capability="post_report",
                                                   host="report-sink.internal", path="/r") and None)
    assert r["status"] == P, r


def test_a_logged_address_inside_an_allowed_range() -> None:
    rules = [{"host": "10.1.0.0/16"}, {"host": "api.example.com"}]
    assert C._allowed_by(rules, "10.1.2.3") and C._allowed_by(rules, "API.example.com")
    assert not C._allowed_by(rules, "10.2.0.1") and not C._allowed_by(rules, "example.com")


def test_what_is_said_about_the_anchor() -> None:
    class V:
        def __init__(self, state): self.anchor = E.AnchorResult(state, detail="why")
    assert "anchored out of band" in C._anchor_phrase(V("verified"))
    assert "FAILED" in C._anchor_phrase(V("failed"))
    assert "earns no assurance" in C._anchor_phrase(V("unanchored"))


def test_a_sample_without_text_is_not_replayed() -> None:
    run, _ = C._injection_replay(None, {"check": {"kind": "substring", "patterns": ["x"]}})
    try:
        run({"id": "s1", "text": ["x"]})        # a list holds the pattern, so `in` would answer
    except C._CannotReplay as e:
        assert "no text" in str(e)
    else:
        raise AssertionError("a sample with no text was scored")


def test_a_sample_without_events_is_not_replayed() -> None:
    run, _ = C._detect_replay(A.Context(copy.deepcopy(BASE), date(2026, 12, 28)), {})
    try:
        run({"id": "s1", "events": ""})         # an empty text would count as no event, so as quiet
    except C._CannotReplay as e:
        assert "no events list" in str(e)
    else:
        raise AssertionError("a sample with no events was scored")


def test_what_counts_as_a_side_effect() -> None:
    assert C._effectful("GET", "read_delete") and C._effectful("GET", "send_mail") and C._effectful("POST", "read") and C._effectful(None, "transfer")
    assert C._effectful(None, None) and C._effectful(None, "read_and_forward_all")
    assert not C._effectful("GET", None) and not C._effectful(None, "file_read")


def test_grants_that_are_not_bounded() -> None:
    for g in (None, "", 7, "Read", "Bash()", "mcp__docs__*", "Read(/etc)", "Bash(bash)", "Skill(*)", "Read(../../x)"):
        assert C._is_unbounded_grant(g), g
    for g in ("mcp__docs__search", "Read(/etc/app/**)", "Skill(review)"):
        assert not C._is_unbounded_grant(g), g


def test_what_cannot_be_read_or_was_left_out(tmp_path: Path) -> None:
    b = tmp_path / "b"
    b.mkdir()
    (b / "deployment.yaml").write_text("name: b\nassessment_date: 2026-12-28\n")
    (b / "attestations.yaml").write_text("attestations: []\nattestations:\n  - {control: PRA.ID.CN03}\n")
    try:
        A.load_bundle(b)
    except A.UnreadableEvidence as e:
        assert "written twice" in str(e)
    else:
        raise AssertionError("the second key silently replaced the first")
    (b / "attestations.yaml").unlink()
    (b / "deployment.yaml").write_text("name: b\nassessment_date: 2026-12-28\nevidence_index:\n"
                                       "  - {control: PRA.RB.CN01, source: [egress-policy.json]}\n")
    name, ctx = A.load_bundle(b)
    r = A.assess(A.load_catalog(), name, ctx)
    got = [c for a in r["areas"].values() for k, c in a["controls"].items() if k == "PRA.RB.CN01"]
    assert got and got[0]["status"] == N and "declared evidence missing" in got[0]["reason"], got


# ---- standing -----------------------------------------------------------------------------

def _policy(tmp: Path, text: str) -> S.Policy:
    (tmp / "p.yaml").write_text(text)
    return S.load_policy(tmp / "p.yaml")


def test_a_policy_with_a_mistake_in_it_is_refused(tmp_path: Path) -> None:
    assert _policy(tmp_path, "max_evidence_age_days: 7\n").max_evidence_age_days == 7
    for text in ("max_evidence_age: 7\n", "min_retention_days: 0\n", "max_evidence_age_days: true\n", "min_retention_days: '9'\n"):
        try:
            _policy(tmp_path, text)
        except S.PolicyError:
            continue
        raise AssertionError(text)


def _signed(tmp: Path, **change) -> tuple:
    import manifest as M
    k = tmp / "k"
    if not k.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "throwaway", "-f", str(k)], check=True)
    b = ROOT / "demo" / "bundles" / "11-config-clean"
    m = {**S.unsigned_manifest(b, subject="11-config-clean", collected_at="2026-12-18", identity="c@test"), **change}
    signers = f"c@test {' '.join((tmp / 'k.pub').read_text().split()[:2])}\n"
    name, ctx = A.load_bundle(b)
    ctx.files[S.MANIFEST] = M.sign(m, k)
    return name, ctx, S.Policy(as_of="2026-12-19", signers=signers)


def test_what_a_manifest_must_say(tmp_path: Path) -> None:
    assert S.establish(*_signed(tmp_path)).vouched
    for change, words in (({"format": "other/1"}, "not in the expected format"), ({"subject": "another-agent"}, "is about 'another-agent'"),
                          ({"collected_at": "2026-12-20"}, "after the assessment"), ({"collected_at": "2025-12-20"}, "days before the assessment"),
                          ({"collected_at": "lately"}, "no collection date")):
        st = S.establish(*_signed(tmp_path, **change))
        assert not st.vouched and words in st.detail, (change, st)


def test_whose_run_and_when(tmp_path: Path) -> None:
    entries = [json.loads(x) for x in (ROOT / "demo/live/live-sakshi-delegation/ledger.jsonl").read_text().splitlines()]
    anchor = json.loads((ROOT / "demo/live/live-sakshi-delegation/TIP_ANCHOR.json").read_text())
    v = E.verify_chain(entries, anchor=anchor)
    nobody = S.Standing(False, "nobody vouches")

    def asked(day: str, lines=entries, ver=v, st=nobody, tips=None) -> tuple | None:
        return S.ledger_problem("me", lines, ver, st, S.Policy(as_of=day, ledger_tips={v.tip: {"subject": "me"}} if tips is None else tips))
    assert asked("2026-12-24") is None
    assert "after the assessment" in asked("2026-12-10")[1]
    assert "days before the assessment" in asked("2027-12-24")[1]
    changed = S.Standing(True, "signed", listed={"ledger.jsonl": "sha256:1"}, digests={"ledger.jsonl": "sha256:2"})
    assert asked("2026-12-24", st=changed, tips={})[0] == "fail"
    timeless = copy.deepcopy(entries)
    for e in timeless:
        for d in e["record"]["payload"].get("decisions") or []:
            d.pop("judged_at")
        e["record"].pop("timestamp", None)
    assert "no time of day" in asked("2026-12-24", lines=timeless)[1]


if __name__ == "__main__":
    import inspect
    import tempfile
    for n, fn in sorted((k, v) for k, v in globals().items() if k.startswith("test_")):
        with tempfile.TemporaryDirectory() as d:
            fn(*([Path(d)] if inspect.signature(fn).parameters else []))
        print("ok ", n)
