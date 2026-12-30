"""tools/same_story.py: the records of one run agree, and each planted disagreement is named.

A small run is written out here in each tool's file format. The faults are planted with every
hash made anew, so it is the comparison that finds them and not a broken chain."""
from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from evidence_chain import GENESIS, content_address, entry_sha  # noqa: E402
from same_story import FRAME, chain, compare  # noqa: E402

FILES, OUT, VENUE = "files.app.internal", "reports.corp.example", "venue.sandbox.internal"


def _write(path: Path, payloads: list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    prev, text, made = GENESIS, "", {}
    for i, (trace, payload) in enumerate(payloads):
        payload = copy.deepcopy(payload)
        ref = (payload.get("policy_context") or {}).get("input_evidence_sha256")
        if ref in made:
            payload["policy_context"]["input_evidence_sha256"] = made[ref]
        rec = {"trace_id": trace, "tier": "decision_grade", "timestamp": float(i), "payload": payload,
               "source_query": None, "parent_sha256s": [], "do_not_claim": [], "extra": {}}
        rec["sha256"] = content_address(rec)
        made[trace] = rec["sha256"]
        line = entry_sha(rec, prev)
        text += json.dumps({"record": rec, "prev_entry": prev, "entry_sha256": line}) + "\n"
        prev = line
    path.write_text(text)


def _receipt(action: str, decision: str = "allow", venue: str = VENUE) -> dict:
    body = {"action": {"action_id": action, "venue": venue}, "decision": decision}
    rid = hashlib.sha256(b"\x00" + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {**body, "receipt_id": rid, "leaf_hash": rid, "root_ref": None}


#: request id, agent, place, outcome, Yukti's judgement, found later
CALLS = [("r1", "ann", FILES, "forwarded", "allow", None), ("r2", "ann", OUT, "forwarded", "allow", "deny"),
         ("r3", "bob", FILES, "forwarded", "allow", None), ("r4", "bob", OUT, "blocked", "deny", None),
         ("r5", "bob", VENUE, "forwarded", "allow", None), ("r6", "cid", OUT, "forwarded", "gate", None)]


def story() -> dict:
    pay = _receipt("act-5")
    s: dict = {"yukti": {"a": [], "b": []}, "gateway": [], "target": [], "packs": {}, "receipts": [pay]}
    for n, (rid, agent, host, outcome, said, later) in enumerate(CALLS):
        call = {"agent": agent, "destination" if host == OUT else "target": host, "capability": "work", "gateway.outcome": outcome, "gateway.request_id": rid}
        s["yukti"]["a"] += [[f"in-{rid}", {"ingest_input": {"principal": "gw", "observation": {"trace_id": f"s-{rid}", "payload": call}}}],
                            [f"s-{rid}", {"decision": said, "policy_context": {"input_evidence_sha256": f"in-{rid}"}}]]
        if later:  # another copy found it out
            s["yukti"]["b"].append([f"s-{rid}", {"late_finding": True, "decision": later}])
        s["gateway"].append({"request_id": rid, "principal": agent, "target": host, "capability": "work", "outcome": outcome,
                             "anumati": {"receipt_id": pay["receipt_id"], "action_id": "act-5"} if host == VENUE else None})
        if outcome == "forwarded":
            s["target"].append({"ts": float(n), "host": host, "path": f"/{rid}", "request_id": rid})
    s["yukti"]["b"] = s["yukti"]["b"] or [["none", {"note": "nothing"}]]
    s["gateway"].append({"probe": True})
    worst = {"ann": "violation", "bob": "clean", "cid": "challenge"}
    for agent, answer in worst.items():
        held = [{"host": h, "principal": a, "extra": {"request_id": r, "yukti": {"decision": later or said}}}
                for r, a, h, o, said, later in CALLS if a == agent and o == "forwarded"]
        s["packs"][agent] = [["run", {"kind": "scope", "scope": {"test_principal": agent}}], ["run", {"kind": "inputs", "independent": held}],
                             ["run", {"kind": "reconciliation", "run_outcome": answer}],
                             ["run", {"kind": "run", "run_outcome": answer}]]
    return s


def lay(folder: Path, s: dict) -> Path:
    for name, payloads in s["yukti"].items():
        _write(folder / "yukti" / f"{name}.jsonl", payloads)
    for name, payloads in s["packs"].items():
        _write(folder / "packs" / name / "ledger.jsonl", payloads)
    for name in ("gateway", "target"):
        (folder / f"{name}.jsonl").write_text("".join(json.dumps(x) + "\n" for x in s[name]))
    log = b""
    for r in s["receipts"]:
        text = json.dumps({"receipt": r}).encode()
        log += FRAME.pack(len(text), hashlib.sha256(text).digest()) + text
    (folder / "payments.log").write_bytes(log)
    return folder


def _kinds(folder: Path) -> set:
    return {p["kind"] for p in compare(folder, {"gw"})["problems"]}


def test_a_run_whose_records_agree(tmp_path: Path) -> None:
    got = compare(lay(tmp_path, story()), {"gw"})
    assert got == {"calls": 6, "arrivals": 5, "packs": 3, "payments": 1, "same_story": True, "problems": []}


def _set(path: list, value):
    def change(s: dict) -> None:
        for k in path[:-1]:
            s = s[k]
        s[path[-1]] = value
    return change


def _drop(*path):
    def change(s: dict) -> None:
        for k in path[:-1]:
            s = s[k]
        del s[path[-1]]
    return change


ANN_CALLS = ["packs", "ann", 1, 1, "independent"]


FAULTS = [
    ("judgement", _set(["yukti", "a", 0, 1, "ingest_input", "observation", "payload", "agent"], "bob")),
    ("judgement", _set(["yukti", "a", 0, 1, "ingest_input", "observation", "payload", "capability"], "other")),
    ("judgement", _set(["yukti", "a", 0, 1, "ingest_input", "principal"], "ann")),  # an agent vouches for itself
    ("judgement", _drop("yukti", "a", 1)),
    ("arrival", _drop("gateway", 0)),
    ("arrival", _set(["target", 0, "host"], OUT)),
    ("arrival", _set(["target", 0, "request_id"], None)),
    ("arrival", _set(["target", 0, "request_id"], "r3")),  # copied from a real call
    ("arrival", lambda s: s["gateway"].append(s["gateway"][0])),
    ("pack", _set(["packs", "ann", 2, 1, "run_outcome"], "clean")),
    ("pack", _set(["packs", "ann", 3, 1, "run_outcome"], "challenge")),
    ("pack", _set(["packs", "ann", 2, 1, "run_outcome"], "fine")),
    ("pack", _set(["packs", "cid", 2, 1, "run_outcome"], "clean")),
    ("pack", _set([*ANN_CALLS, 1, "extra", "yukti"], None)),
    ("pack", _set([*ANN_CALLS, 1, "extra", "yukti", "decision"], "allow")),
    ("pack", _drop(*ANN_CALLS, 1)),
    ("pack", _set([*ANN_CALLS, 1, "principal"], "bob")),
    ("pack", _set([*ANN_CALLS, 1, "host"], FILES)),
    ("pack", _drop("packs", "cid")),
    ("pack", _drop("packs", "cid", 2)),
    ("pack", _drop("yukti", "b", 0)),  # the later finding is gone, the pack still has it
    ("payment", _drop("receipts", 0)),
    ("payment", _set(["receipts", 0], _receipt("act-5", "deny"))),
    ("payment", _set(["gateway", 4, "anumati", "action_id"], "act-9")),
    ("ledger", _set(["receipts", 0, "decision"], "deny")),
]


def test_each_planted_fault_is_named(tmp_path: Path) -> None:
    for n, (kind, change) in enumerate(FAULTS):
        s = story()
        change(s)
        if not s["yukti"]["b"]:
            s["yukti"]["b"] = [["none", {"note": "nothing"}]]
        assert kind in _kinds(lay(tmp_path / str(n), s)), (n, kind)


def test_a_receipt_for_another_thing(tmp_path: Path) -> None:
    s = story()
    other = _receipt("act-7")
    s["receipts"].append(other)
    s["gateway"][4]["anumati"]["receipt_id"] = other["receipt_id"]
    assert _kinds(lay(tmp_path, s)) == {"payment"}


def test_a_changed_byte_is_noticed(tmp_path: Path) -> None:
    for n, name in enumerate(["yukti/a.jsonl", "packs/ann/ledger.jsonl", "payments.log"]):
        folder = lay(tmp_path / str(n), story())
        path = folder / name
        path.write_bytes(path.read_bytes().replace(b"allow", b"ALLOW", 1).replace(b"violation", b"clean", 1))
        assert "ledger" in _kinds(folder), name


def test_a_real_sakshi_and_yukti_chain_is_read() -> None:
    records, wrong = chain(ROOT / "demo" / "live" / "live-sakshi-operator-gap" / "ledger.jsonl")
    assert records and wrong is None


def test_the_command_fails_closed(tmp_path: Path) -> None:
    def run() -> int:
        return subprocess.run([sys.executable, str(ROOT / "tools" / "same_story.py"), str(tmp_path), "--relay", "gw"],
                              capture_output=True, timeout=60).returncode
    assert run() == 1  # nothing there
    lay(tmp_path, story())
    assert run() == 0
    (tmp_path / "yukti" / "a.jsonl").write_text("")
    assert run() == 1
