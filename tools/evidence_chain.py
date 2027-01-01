#!/usr/bin/env python3
"""Independent re-derivation of the yukti / Sakshi evidence-chain scheme, plus
fail-closed verification of an out-of-band tip anchor.

Pramana is a second line. To verify yukti's and Sakshi's committed hash chains it
must NOT import their code - trusting the system's own verifier to vouch for the
system is self-attestation, the very thing a second line exists to replace. So the
hash primitives and the anchor-signature check below are re-implemented here from
the on-disk byte contract (yukti docs/anchor-format.md, the authoritative cross-repo
spec) and are checked to reproduce the committed `entry_sha256` / `sha256` values
and to verify the committed signatures exactly. If yukti ever changes its
canonicalization these diverge and verification fails loudly - which is the correct
second-line behaviour, not something to paper over.

Scheme (yukti ChainFileEvidenceStore; spec §2–§3):
  * per record   sha256       = sha256(json.dumps(identity, sort_keys=True))
                 identity      = {trace_id, tier, timestamp, payload, source_query,
                                  parent_sha256s (sorted), do_not_claim, extra}
                                 - note: the record's own `sha256` is NOT in identity.
  * per line     entry_sha256 = sha256(json.dumps({"record": <full record incl sha256>,
                                  "prev_entry": <prev>}, sort_keys=True))
  * linkage      prev_entry   == the previous line's entry; genesis = 64 zeros.
  * tip          walk from GENESIS chaining on the RECOMPUTED entry hashes (never the
                 stored `entry_sha256`), so any edit to any record changes the tip.
                 The final recomputed value is the tip (spec §3).

The tip anchor (spec §4–§7). A hash chain is tamper-evident only against naive edits:
a holder who rewrites the whole ledger recomputes every hash - a bare in-pack tip file
included - so an in-pack `published-tip.txt` proves nothing against a full re-stitch.
The defence is a signature over the tip, made with a key the holder does not have.
This module reports three states, fail-closed (spec §5):

  * verified   - an anchor is present, signs exactly the recomputed tip, and the
                 signer is the pinned trust root.
  * failed     - an anchor is present but the recomputed tip differs (a re-stitch),
                 the signer is untrusted, or the signature is bad. This is a tamper
                 signal and fails the whole verification.
  * unanchored - no signed anchor; at most a bare in-pack tip, which is NOT
                 out-of-band evidence. A verifier that requires assurance treats this
                 as a failure; Pramana reports it honestly and never calls it anchored.

Two anchor surfaces, same key, different namespace (spec §7):
  1. TIP_ANCHOR.json     - detached SSH signature over the raw tip, namespace
                           "yukti-evidence-tip".
  2. GIT_TAG_ANCHOR.json - a Pramana-side carrier for an SSH-signed git tag whose
                           message records the tip, namespace "git" (git's default).
                           `signed_object` is the verbatim tag object so the signature
                           is checkable offline, without the anchor repo on hand.

Signature checking shells out to `ssh-keygen -Y verify` - the spec's own verification
command - rather than re-implementing ed25519 (a hand-rolled crypto primitive would be
worse, not more independent). It is offline and deterministic: same bytes, same verdict.

No LLM, no network. Pure function of the bytes plus the pinned trust root.
"""
from __future__ import annotations

import hashlib
import json
import math
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

GENESIS = "0" * 64

# --- pinned trust root (spec §6) -------------------------------------------
# The canonical, ratified allowed_signers triple, byte-identical to the spec and
# carrying NO `namespaces=` restriction, so one line verifies both the
# "yukti-evidence-tip" (TIP_ANCHOR.json) and "git" (signed tag) surfaces. It MUST
# come from outside any pack - it is pinned here, never read from a bundle.
TRUST_ROOT_IDENTITY = "34012423+Jiten76@users.noreply.github.com"
TRUST_ROOT_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDVBdvVtmxJx07KhoofhHmLBpndnRyOo7M2UPAXCZ/3B"
TRUST_ROOT_ALLOWED_SIGNERS = f"{TRUST_ROOT_IDENTITY} {TRUST_ROOT_PUBKEY}\n"

# Namespaces (spec §5, §7). A surface is verified under exactly one.
NS_TIP = "yukti-evidence-tip"
NS_GIT = "git"

_SIG_BEGIN = "-----BEGIN SSH SIGNATURE-----"


class UnreadableEvidence(ValueError):
    """Evidence two readers could understand differently. Refused, never interpreted."""


def _one_key_each(pairs: list) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise UnreadableEvidence(f"the key {k!r} is written twice in one object")
        out[k] = v
    return out


def _no_such_number(text: str):
    raise UnreadableEvidence(f"{text} is not a number in JSON")


def _finite(text: str) -> float:
    v = float(text)
    return v if math.isfinite(v) else _no_such_number(text)


def strict_loads(text: str):
    """json.loads, minus the two things it lets through. A key written twice: the last one
    wins, so a hash over the parsed record says nothing about the first. And NaN and
    Infinity, which JSON does not have and which no limit can be compared with."""
    return json.loads(text, object_pairs_hook=_one_key_each, parse_constant=_no_such_number, parse_float=_finite)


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


# --- anchor signature verification -----------------------------------------

@dataclass
class AnchorResult:
    """Tri-state out-of-band anchor verdict (spec §5). `state` is one of
    'verified' | 'failed' | 'unanchored'."""
    state: str
    surface: str | None = None      # "tip_anchor_json" | "git_tag" | None
    namespace: str | None = None    # NS_TIP | NS_GIT | None
    signer: str | None = None
    detail: str = ""

    @property
    def verified(self) -> bool:
        return self.state == "verified"

    @property
    def failed(self) -> bool:
        return self.state == "failed"


def _ssh_keygen_available() -> bool:
    return shutil.which("ssh-keygen") is not None


def _ssh_verify(payload: bytes, signature: str, *, namespace: str, identity: str | None = None,
                allowed_signers: str | None = None) -> bool:
    """Run the spec's verification command, against the PINNED trust root unless the
    assessor's policy names other signers (tools/standing.py). The payload is fed on
    stdin; exit 0 means a good signature by the trusted signer.
    Any tool error, bad signature, or untrusted signer returns False (fail-closed)."""
    if not _ssh_keygen_available():
        return False
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        allowed = d / "allowed_signers"
        allowed.write_text(allowed_signers or TRUST_ROOT_ALLOWED_SIGNERS, encoding="utf-8")
        sig = d / "tip.sig"
        sig.write_text(signature, encoding="utf-8")
        try:
            r = subprocess.run(
                ["ssh-keygen", "-Y", "verify", "-f", str(allowed),
                 "-I", identity or TRUST_ROOT_IDENTITY, "-n", namespace, "-s", str(sig)],
                input=payload, capture_output=True, timeout=15,
            )
        except Exception:
            return False
        return r.returncode == 0


def _verify_tip_anchor_json(recomputed_tip: str, anchor: dict) -> AnchorResult:
    """Spec §4–§5: detached SSH signature over the raw tip, namespace yukti-evidence-tip."""
    tip = anchor.get("tip")
    sig = anchor.get("signature")
    identity = anchor.get("identity")
    if not tip or not sig:
        return AnchorResult("failed", "tip_anchor_json", NS_TIP, identity,
                            "TIP_ANCHOR.json is missing its tip or signature")
    if tip != recomputed_tip:
        return AnchorResult("failed", "tip_anchor_json", NS_TIP, identity,
                            f"anchor tip {tip[:12]} != recomputed tip {recomputed_tip[:12]} "
                            f"(the ledger was re-stitched or truncated)")
    if identity != TRUST_ROOT_IDENTITY:
        return AnchorResult("failed", "tip_anchor_json", NS_TIP, identity,
                            f"anchor identity {identity!r} is not the pinned trust root")
    # The signed payload is the RAW tip hex, no trailing newline (spec §5).
    if not _ssh_verify(recomputed_tip.encode(), sig, namespace=NS_TIP):
        return AnchorResult("failed", "tip_anchor_json", NS_TIP, identity,
                            "signature does not verify against the pinned trust root "
                            "(bad signature or untrusted signer)")
    return AnchorResult("verified", "tip_anchor_json", NS_TIP, identity,
                        "detached SSH signature over the recomputed tip verifies against "
                        "the pinned trust root (namespace yukti-evidence-tip)")


def _split_signed_object(obj: str) -> tuple[bytes, str] | None:
    """Split a verbatim SSH-signed git tag object into (signed_payload_bytes, signature).
    git signs the tag text up to the signature block, under namespace 'git'."""
    idx = obj.find(_SIG_BEGIN)
    if idx < 0:
        return None
    payload = obj[:idx]
    signature = obj[idx:]
    return payload.encode("utf-8"), signature


def _verify_git_tag_anchor(recomputed_tip: str, anchor: dict) -> AnchorResult:
    """Spec §7 surface 2: an SSH-signed git tag whose message records the tip,
    verified offline from the carried tag object, namespace 'git'."""
    tip = anchor.get("tip")
    obj = anchor.get("signed_object")
    tag = anchor.get("tag")
    if not tip or not obj:
        return AnchorResult("failed", "git_tag", NS_GIT, None,
                            "GIT_TAG_ANCHOR.json is missing its tip or signed_object")
    if tip != recomputed_tip:
        return AnchorResult("failed", "git_tag", NS_GIT, None,
                            f"anchor tip {tip[:12]} != recomputed tip {recomputed_tip[:12]} "
                            f"(the ledger was re-stitched or truncated)")
    if recomputed_tip not in obj:
        return AnchorResult("failed", "git_tag", NS_GIT, None,
                            "the recomputed tip is not recorded in the signed tag object")
    split = _split_signed_object(obj)
    if split is None:
        return AnchorResult("failed", "git_tag", NS_GIT, None,
                            "the carried tag object has no SSH signature block")
    payload, signature = split
    if not _ssh_verify(payload, signature, namespace=NS_GIT):
        return AnchorResult("failed", "git_tag", NS_GIT, None,
                            "the signed tag object does not verify against the pinned trust "
                            "root (bad signature or untrusted signer)")
    where = f"signed git tag {tag}" if tag else "signed git tag"
    return AnchorResult("verified", "git_tag", NS_GIT, TRUST_ROOT_IDENTITY,
                        f"{where} verifies against the pinned trust root (namespace git) and "
                        f"its message records the recomputed tip")


def verify_anchor(recomputed_tip: str, anchor: dict | None) -> AnchorResult:
    """Verify a bundle's out-of-band anchor against the recomputed tip and the pinned
    trust root. `anchor` is a parsed TIP_ANCHOR.json or GIT_TAG_ANCHOR.json dict, or
    None. Returns the tri-state verdict; None (or an unrecognised shape) is 'unanchored'."""
    if not anchor or not isinstance(anchor, dict):
        return AnchorResult("unanchored", None, None, None,
                            "no signed out-of-band anchor in this bundle")
    # The anchor carries a cryptographic signature that MUST be verified. If the
    # verifier (ssh-keygen) is not installed we cannot verify it, so fail closed with
    # a DISTINCT verdict: never a silent pass, and never mislabelled as a bad signature.
    if ("signed_object" in anchor or "signature" in anchor) and not _ssh_keygen_available():
        return AnchorResult("failed", None, None, anchor.get("identity"),
                            "ssh-keygen is required to verify the out-of-band anchor but is "
                            "not on PATH; refusing to pass an unverifiable anchor. This is a "
                            "missing verifier, not a bad signature: install OpenSSH (ssh-keygen).")
    if "signed_object" in anchor:
        return _verify_git_tag_anchor(recomputed_tip, anchor)
    if "signature" in anchor:
        return _verify_tip_anchor_json(recomputed_tip, anchor)
    return AnchorResult("unanchored", None, None, None,
                        "anchor file present but carries neither a signature nor a signed_object")


# --- chain verification -----------------------------------------------------

@dataclass
class ChainVerification:
    records: int
    tip: str                        # the RECOMPUTED tip (spec §3)
    anchor: AnchorResult
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """Verification holds iff the chain has no integrity defect AND no anchor,
        when present, failed. An unanchored-but-intact chain is `ok` (its integrity
        holds); callers that require assurance consult `anchored` as well."""
        return not self.problems

    @property
    def anchored(self) -> bool:
        return self.anchor.state == "verified"

    # kept for callers/text that want the one-word anchor state
    @property
    def anchor_state(self) -> str:
        return self.anchor.state


#: The only keys a yukti ledger line carries (same rule as yukti 0.6.2's verifier,
#: re-implemented here, never imported).
LEDGER_LINE_KEYS = frozenset({"entry_sha256", "prev_entry", "record"})


def verify_chain(entries: list, anchor: dict | None = None,
                 inpack_tip: str | None = None) -> ChainVerification:
    """Walk a yukti-format chain, checking per-record content-address, per-line
    linkage, and the recomputed tip (spec §3); then verify the out-of-band anchor
    fail-closed (spec §5). Every problem names the line and what broke, so a tampered
    or truncated ledger is located, not just detected.

    `anchor`      - a parsed TIP_ANCHOR.json / GIT_TAG_ANCHOR.json dict, or None.
    `inpack_tip`  - a bare in-pack tip string (e.g. published-tip.txt). This is NOT an
                    anchor: the holder writes it, so a match proves nothing. It is used
                    only as a cheap self-consistency check - a MISMATCH is a tamper/
                    truncation signal and is reported; a match earns no assurance.
    """
    prev = GENESIS
    problems: list[str] = []
    n = 0
    for i, e in enumerate(entries, 1):
        if not (isinstance(e, dict) and "record" in e and "entry_sha256" in e):
            problems.append(f"L{i}: not a yukti chain entry (missing record/entry_sha256)")
            prev = ""  # linkage cannot hold past an unreadable line
            continue
        extra = sorted(set(e) - LEDGER_LINE_KEYS)
        if extra:
            # The entry hash covers prev_entry and record only, so a key beside them
            # would ride along unverified. Not a ledger line; linkage stops here, so
            # the recomputed tip differs and an anchor over the intact tip fails.
            problems.append(f"L{i}: unexpected key(s) {extra} beside the hashed record")
            prev = ""
            continue
        rec = e["record"]
        recomputed_entry = entry_sha(rec, prev)  # chain on the RECOMPUTED running hash
        if content_address(rec) != rec.get("sha256"):
            problems.append(f"L{i}: record content-address mismatch (edited record?)")
        if e.get("prev_entry") != prev:
            problems.append(f"L{i}: chain linkage broken (deleted/reordered line?)")
        if e.get("entry_sha256") != recomputed_entry:
            problems.append(f"L{i}: entry hash mismatch (edited line?)")
        prev = recomputed_entry
        n += 1

    tip = prev
    if inpack_tip is not None and inpack_tip != tip:
        problems.append(
            f"in-pack tip {inpack_tip[:12]} does not match the recomputed tip "
            f"{tip[:12]} (tail truncation or a forked chain?)"
        )

    anchor_result = verify_anchor(tip, anchor)
    if anchor_result.failed:
        problems.append(f"out-of-band anchor failed: {anchor_result.detail}")

    return ChainVerification(n, tip, anchor_result, problems)
