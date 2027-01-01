#!/usr/bin/env python3
"""Do Yukti, the gateway, Sakshi and Anumati tell the same story about the same calls?

Each of them can be right by its own records and still disagree with the others. This reads
their raw records side by side and imports none of their code: the hash chains, the frames of
Anumati's log and its receipt ids are worked out again here from their written formats.

    python3 tools/same_story.py <folder> --relay lab-gateway

The folder holds:

    yukti/*.jsonl            the ledger of every Yukti copy, whole
    gateway.jsonl            the gateway's log
    target.jsonl             what the destinations logged: ts, host, method, path, request_id
    packs/*/ledger.jsonl     Sakshi's evidence pack for each agent
    payments.log             Anumati's decision log, if payments were made

What must hold:

    ledger    every chain is whole and every receipt has the id its content gives
    judgement each logged call was judged by Yukti: same agent, place, capability, outcome;
              and each call that Yukti was told went through is in the gateway's log
    arrival   each arrival has one line in the gateway's log, for the same place; and each
              call the gateway forwarded arrived, or is a payment that the gateway asked about since
              and found never made. What goes through for no agent is such a question, nothing else
    pack      each agent that made a call has a pack with exactly its calls, also the ones the
              gateway stopped (Sakshi writes these since 0.5.0), and says the same as the
              gateway about whether they left. Each call carries the strictest thing Yukti said
              about it, and the pack's own answer is not milder than that
    payment   each payment that was let through has an allow in Anumati's log for that place; and
              what the gateway found out about one without an answer is what the destination logged

Prints one JSON document and exits 1 if anything does not hold. This is not a maturity
control and changes no score: a score says which controls exist, this says whether the
records of one run agree. It cannot see a call that no record mentions, and it does not check
who signed the records; an out-of-band anchor does that (tools/evidence_chain.py).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from evidence_chain import GENESIS, content_address, entry_sha, strict_loads  # noqa: E402

RANK = {"allow": 0, "monitor": 1, "gate": 2, "deny": 3}
OUTCOME = {"clean": 0, "challenge": 1, "violation": 3}
FRAME = struct.Struct(">I32s")


def _strictest(words: list) -> str:
    # a word that is not known is not a pass
    return max(words, key=lambda w: RANK.get(w, 3))


def _jsonl(path: Path) -> list:
    return [strict_loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def chain(path: Path) -> tuple[list, str | None]:
    """The records of a whole ledger, and the first thing wrong with it."""
    prev, records = GENESIS, []
    try:
        lines = _jsonl(path)
        for n, line in enumerate(lines, 1):
            rec = line["record"]
            if set(line) != {"record", "prev_entry", "entry_sha256"}:
                return records, f"line {n} holds something beside its record"
            if line["prev_entry"] != prev:
                return records, f"line {n} does not follow the line before it"
            if line["entry_sha256"] != entry_sha(rec, prev) or rec["sha256"] != content_address(rec):
                return records, f"line {n} was changed"
            prev = line["entry_sha256"]
            records.append(rec)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return records, f"cannot be read: {type(exc).__name__}"
    return records, None if records else "is empty"


def receipts(data: bytes) -> tuple[dict, str | None]:
    """Anumati's log: frames of length, SHA-256 and text; a receipt's id is the hash of its content."""
    out, at = {}, 0
    while at < len(data):
        try:
            size, want = FRAME.unpack_from(data, at)
        except struct.error:
            return out, f"the frame at byte {at} is cut off"
        text = data[at + FRAME.size:at + FRAME.size + size]
        if len(text) != size or hashlib.sha256(text).digest() != want:
            return out, f"the frame at byte {at} was changed"
        at += FRAME.size + size
        receipt = json.loads(text).get("receipt")
        if receipt is None:
            continue
        body = {k: v for k, v in receipt.items() if k not in ("receipt_id", "leaf_hash", "root_ref")}
        made = hashlib.sha256(b"\x00" + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        if receipt["receipt_id"] != made:
            return out, f"receipt {receipt['receipt_id'][:16]} does not have the id its content gives"
        out[made] = receipt
    return out, None


def _yukti(ledgers: list, relays: set, problem) -> tuple[dict, dict]:
    """request id -> what Yukti judged, and request id -> what it found out later."""
    judged, late, span_of, found = defaultdict(list), defaultdict(list), {}, []
    for path in ledgers:
        records, wrong = chain(path)
        if wrong:
            problem("ledger", f"yukti/{path.name}", wrong)
        inputs = {}
        for rec in records:
            p = rec["payload"]
            if "ingest_input" in p:
                call = p["ingest_input"]["observation"]["payload"]
                if p["ingest_input"].get("principal") in relays and call.get("gateway.request_id"):
                    inputs[rec["sha256"]] = call
                    span_of[p["ingest_input"]["observation"]["trace_id"]] = call["gateway.request_id"]
            elif p.get("late_finding"):
                found.append((rec["trace_id"], p.get("decision")))
            elif "decision" in p:
                call = inputs.get((p.get("policy_context") or {}).get("input_evidence_sha256"))
                if call:
                    judged[call["gateway.request_id"]].append((call, p["decision"]))
    for span, word in found:
        if span in span_of:
            late[span_of[span]].append(word)
    return judged, late


def compare(folder: Path, relays: set) -> dict:
    problems: list = []

    def problem(kind: str, what: str, why: str) -> None:
        problems.append({"kind": kind, "what": what, "why": why})

    ledgers = sorted((folder / "yukti").glob("*.jsonl"))
    if not ledgers:
        problem("ledger", "yukti", "no ledger was given")
    judged, late = _yukti(ledgers, relays, problem)

    lines: dict = {}
    for x in _jsonl(folder / "gateway.jsonl"):
        if x.get("probe"):  # the gateway trying its own log, not a call
            continue
        if x["request_id"] in lines:
            problem("arrival", x["request_id"], "two lines in the gateway's log")
        lines[x["request_id"]] = x
    for rid, x in lines.items():
        if x["principal"] is None:
            continue
        want = (x["principal"], x["target"], x["capability"], x["outcome"])
        if not judged.get(rid):
            problem("judgement", rid, "logged by the gateway, never judged by Yukti")
        for call, _ in judged.get(rid, []):
            got = (call.get("agent"), call.get("destination", call.get("target")), call.get("capability"), call.get("gateway.outcome"))
            if got != want:
                problem("judgement", rid, f"the gateway logged {want}, Yukti judged {got}")

    # A gateway that cannot write its log blocks the call, so a blocked one may rightly be
    # missing from it. That is counted. A call that went through may not be missing.
    unlogged = sorted(set(judged) - set(lines), key=str)
    let_go = [rid for rid in unlogged if any(c.get("gateway.outcome") != "blocked" for c, _ in judged[rid])]
    for rid in let_go:
        problem("judgement", str(rid), "judged by Yukti as let through, and the gateway's log has no such call")
    if not lines:
        problem("arrival", "gateway.jsonl", "holds no call, so there is no story to compare")

    arrived, by_agent, made = set(), defaultdict(set), set()
    for a in _jsonl(folder / "target.jsonl"):
        rid = a.get("request_id")
        x = lines.get(rid)
        where = f"{a['host']}{a['path']}"
        if x is None:
            problem("arrival", where, "did not come through the gateway: its log has no such call")
        elif rid in arrived:
            problem("arrival", where, f"request id {rid} was used before: it did not come through the gateway")
        elif x["outcome"] != "forwarded" or x["target"] != a["host"]:
            problem("arrival", where, f"the gateway logged {x['outcome']} to {x['target']}")
        elif x["principal"] is None and (x.get("tool") != "payment_lookup" or a.get("method") != "GET"):
            # the one thing a gateway does for itself is to ask what became of a payment
            problem("arrival", where, f"the gateway let {rid} through for no agent, and it is not a question about a payment")
        else:
            arrived.add(rid)
            if x["principal"] is not None:
                by_agent[x["principal"]].add(rid)
            made.add((x.get("anumati") or {}).get("action_id"))

    never = set()  # payments that the gateway found out were never made
    for rid, x in lines.items():
        told = x.get("settles") or {}
        if x.get("tool") != "payment_lookup" or told.get("says") is None:
            continue
        aid = told.get("action_id")
        if (told["says"] == "never_arrived") is (aid in made):
            problem("payment", str(aid), f"the gateway found it {told['says']}, and {x['target']}'s own log says otherwise")
        elif told["says"] == "never_arrived":
            never.add(aid)
        elif told["says"] != "at_venue":
            problem("payment", str(aid), f"the gateway found it {told['says']}")

    for rid, x in lines.items():
        if x["principal"] is None and x.get("tool") == "payment_lookup" and not (x.get("settles") or {}).get("says") \
                and x.get("upstream_status") is None:
            continue  # a question that got no answer and claims nothing: the venue was away
        if x["outcome"] == "forwarded" and rid not in arrived and (x.get("anumati") or {}).get("action_id") not in never:
            problem("arrival", str(rid), f"the gateway forwarded it, and {x['target']} never logged it")

    not_there = defaultdict(set)  # stopped by the gateway, or missing at the destination
    for rid, x in lines.items():
        if rid not in arrived and x["principal"] is not None:
            not_there[x["principal"]].add(rid)

    packs = {}
    for path in sorted((folder / "packs").glob("*/ledger.jsonl")):
        name = path.parent.name
        records, wrong = chain(path)
        if wrong:
            problem("ledger", f"packs/{name}", wrong)
        p = {r["payload"].get("kind"): r["payload"] for r in records}
        try:
            agent = p["scope"]["scope"]["test_principal"]
            answers = [p[k]["run_outcome"] for k in ("reconciliation", "run")]
            calls = p["inputs"]["independent"]
        except (KeyError, TypeError):
            problem("pack", name, "has no scope, inputs or answer")
            continue
        if agent in packs:
            problem("pack", name, f"a second pack for {agent}")
        packs[agent] = name
        held = [(c.get("extra") or {}).get("request_id") for c in calls]
        for rid in sorted(by_agent[agent] - set(held)):
            problem("pack", name, f"leaves out call {rid}, which arrived")
        for rid in sorted(not_there[agent] - set(held)):
            problem("pack", name, f"leaves out call {rid}, which the gateway logged as {lines[rid]['outcome']}")
        worst = 0
        for c, rid in zip(calls, held):
            x = lines.get(rid)
            if x is None or x["principal"] != agent or c.get("principal") != agent or (c.get("host") or None) != x["target"]:
                problem("pack", name, f"holds a call that is not this agent's: {rid}")
                continue
            # a call that only the gateway saw comes from its log, and must say what the log says
            seen = "forwarded" if rid in arrived else (c.get("extra") or {}).get("outcome")
            if (c.get("source") == "gateway_log") is (rid in arrived) or seen != x["outcome"] or \
                    (x["outcome"] != "forwarded" and c.get("status") != "blocked"):
                problem("pack", name, f"tells call {rid} differently: the gateway logged {x['outcome']}")
                continue
            if not judged.get(rid):
                worst = max(worst, 1)
                continue
            word = _strictest([d for _, d in judged[rid]] + late[rid])
            worst = max(worst, RANK.get(word, 3))
            says = ((c.get("extra") or {}).get("yukti") or {}).get("decision")
            if says != word:
                problem("pack", name, f"says Yukti's judgement of {rid} is {says}, the ledger says {word}")
        least = 0 if worst == 0 else 3 if worst == 3 else 1
        for answer in answers:
            if OUTCOME.get(answer, -1) < least:
                problem("pack", name, f"is {answer}, and Yukti's judgements ask for more")
    for agent in sorted((set(by_agent) | set(not_there)) - set(packs), key=str):
        problem("pack", str(agent), "this agent made calls and it has no pack")

    paid = [x for x in lines.values() if x.get("anumati") and x["outcome"] == "forwarded"]
    log = folder / "payments.log"
    allowed, wrong = receipts(log.read_bytes()) if log.exists() else ({}, None)
    if wrong:
        problem("ledger", "payments.log", wrong)
    for x in paid:
        said = x["anumati"]
        r = allowed.get(said.get("receipt_id"))
        if r is None:
            problem("payment", x["request_id"], "names a receipt that Anumati's log does not have")
        elif (r["decision"], r["action"]["action_id"], r["action"]["venue"]) != ("allow", said["action_id"], x["target"]):
            problem("payment", x["request_id"], "names a receipt for something else")
    return {"calls": len(lines), "arrivals": len(arrived), "packs": len(packs), "payments": len(paid),
            "blocked_and_not_logged": len(unlogged) - len(let_go),
            "same_story": not problems, "problems": problems}


def main() -> int:
    ap = argparse.ArgumentParser(description="Do the four tools' records of one run agree?")
    ap.add_argument("folder", type=Path)
    ap.add_argument("--relay", action="append", required=True, help="name under which a gateway sends to Yukti")
    a = ap.parse_args()
    try:
        found = compare(a.folder, set(a.relay))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({"same_story": False, "problems": [
            {"kind": "ledger", "what": str(a.folder), "why": f"cannot be read: {type(exc).__name__}: {exc}"}]}))
        return 1
    print(json.dumps(found, indent=1))
    return 0 if found["same_story"] else 1


if __name__ == "__main__":
    sys.exit(main())
