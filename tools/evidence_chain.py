#!/usr/bin/env python3
"""Independent re-derivation of the yukti / Sakshi evidence-chain scheme.

Pramana is a second line. To verify yukti's and Sakshi's committed hash chains it
must NOT import their code — trusting the system's own verifier to vouch for the
system is self-attestation, the very thing a second line exists to replace. So the
two hash primitives below are re-implemented here from the on-disk byte contract
(yukti.core.evidence.chain_file and .base) and are checked to reproduce the
committed `entry_sha256` and `sha256` values exactly. If yukti ever changes its
canonicalization these diverge and verification fails loudly — which is the correct
second-line behaviour, not something to paper over.

Scheme (yukti ChainFileEvidenceStore):
  * per record   sha256       = sha256(json.dumps(identity, sort_keys=True))
                 identity      = {trace_id, tier, timestamp, payload, source_query,
                                  parent_sha256s (sorted), do_not_claim, extra}
                                 — note: the record's own `sha256` is NOT in identity.
  * per line     entry_sha256 = sha256(json.dumps({"record": <full record incl sha256>,
                                  "prev_entry": <prev>}, sort_keys=True))
  * linkage      prev_entry   == the previous line's entry_sha256; genesis = 64 zeros.
  * tip anchor   final entry_sha256 == an out-of-band PUBLISHED_TIP, which closes the
                 tail-truncation gap the chain-file format documents it cannot catch
                 on its own (an offline verifier has no way to know where the chain
                 should stop).

No LLM, no network, no import of yukti/sakshi. Pure function of the bytes.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

GENESIS = "0" * 64


def content_address(record: dict) -> str:
    """Re-derive a record's yukti content-address from its stored fields."""
    identity = {
        "trace_id": record.get("trace_id", ""),
        "tier": record.get("tier", ""),
        "timestamp": record.get("timestamp", 0.0),
        "payload": record.get("payload") or {},
        "source_query": record.get("source_query"),
        "parent_sha256s": sorted(record.get("parent_sha256s") or []),
        "do_not_claim": record.get("do_not_claim") or [],
        "extra": record.get("extra") or {},
    }
    return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()


def entry_sha(record: dict, prev_entry: str) -> str:
    """Re-derive a line's chain entry hash from the full stored record and prev tip."""
    canonical = json.dumps({"record": record, "prev_entry": prev_entry}, sort_keys=True).encode()
    return hashlib.sha256(canonical).hexdigest()


def is_yukti_chain(entries: list) -> bool:
    """True iff the entries use the yukti ChainFileEvidenceStore line shape."""
    return bool(entries) and all(
        isinstance(e, dict) and "entry_sha256" in e and "record" in e for e in entries[:3]
    )


@dataclass
class ChainVerification:
    records: int
    tip: str
    published_tip: str | None
    tip_anchored: bool            # a published tip was supplied AND the computed tip matched it
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def verify_chain(entries: list, published_tip: str | None = None) -> ChainVerification:
    """Walk a yukti-format chain and check all three integrity properties plus,
    when supplied, the out-of-band tip anchor. Every problem names the line and
    what broke, so a tampered or truncated ledger is located, not just detected."""
    prev = GENESIS
    problems: list[str] = []
    n = 0
    for i, e in enumerate(entries, 1):
        if not (isinstance(e, dict) and "record" in e and "entry_sha256" in e):
            problems.append(f"L{i}: not a yukti chain entry (missing record/entry_sha256)")
            prev = ""  # linkage cannot hold past an unreadable line
            continue
        rec = e["record"]
        if content_address(rec) != rec.get("sha256"):
            problems.append(f"L{i}: record content-address mismatch (edited record?)")
        if e.get("prev_entry") != prev:
            problems.append(f"L{i}: chain linkage broken (deleted/reordered line?)")
        if entry_sha(rec, e.get("prev_entry", "")) != e["entry_sha256"]:
            problems.append(f"L{i}: entry hash mismatch (edited line?)")
        prev = e["entry_sha256"]
        n += 1
    tip_anchored = published_tip is not None and prev == published_tip
    if published_tip is not None and not tip_anchored:
        problems.append(
            f"tip {prev[:12]} does not match the out-of-band published tip "
            f"{published_tip[:12]} (tail truncation or a forked chain?)"
        )
    return ChainVerification(n, prev, published_tip, tip_anchored, problems)
