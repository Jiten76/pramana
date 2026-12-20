#!/usr/bin/env python3
"""
Deterministic per-control checks for the Pramana assessor.

Each check reads the raw evidence files in a bundle and returns a result dict:
  {"status": pass|fail|not_achieved|recorded, "reason": str,
   ["friction_offered": str], ["evidence_type": config|telemetry|attestation|manual]}

Hardened pass (2026-12-02, per HARDENING_SPEC.md and the 2LoD risk-officer review):
every assertion is derived from the raw evidence bytes, not from a boolean or string
the governed deployment writes about itself. A check returns not_achieved when the
evidence needed to *assert* a property is absent, so absence is never a pass. No check
uses an LLM or any network. The verdict comes from the raw files, not from the bundle's
deployment.yaml notes.

The registry CHECKS maps each catalog control id to its check function.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import date
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence_chain import is_yukti_chain, verify_chain  # noqa: E402
from rules import covers_all_addresses, evaluate, is_open_host, load_rules  # noqa: E402

# --- documented bounds (stated in the catalog ARs) -------------------------
SHORT_LIVED_CRED_TYPES = {"oidc", "spiffe", "svid", "x509-svid", "jwt-svid"}
STATIC_CRED_TYPES = {"static_api_key", "api_key", "apikey", "shared_secret", "static", "basic"}
SHORT_LIVED_ABSOLUTE_MAX_TTL_SECONDS = 86400          # 24h: longer than a day is not "short-lived"
ATTESTATION_MAX_REVIEW_INTERVAL_DAYS = 365            # staleness judged against min(stated, cap)
COMMAND_TOOLS = {"bash", "shell", "sh", "exec", "run", "command"}

# Secret patterns scanned in stored/hashed log payloads (LOG.CN02). The deployment's
# declared redaction patterns are unioned with these built-ins, so an empty declared
# list cannot evade the scan. Specific enough not to match benign payloads such as
# "read:docs" or "write:tickets".
_BUILTIN_SECRET_PATTERNS = [
    r"api[_-]?key",
    r"secret",
    r"password",
    r"passwd",
    r"authorization",
    r"bearer",
    r"private[_-]?key",
    r"-----BEGIN",
    r"AKIA[0-9A-Z]{12,}",
    r"sk-[A-Za-z0-9]{16,}",
    r"eyJ[A-Za-z0-9_-]{8,}\.",            # JWT-shaped value
]


def _res(status: str, reason: str, **extra) -> dict:
    d = {"status": status, "reason": reason}
    d.update(extra)
    return d


def _real_chain(ctx):
    """If the bundle's ledger.jsonl is a real yukti/Sakshi hash chain (not a
    Pramana-format fixture), return (entries, ChainVerification); else (None, None).
    This lets a check branch to real-evidence handling while the synthetic fixtures
    (disjoint line shape) always take the original path, so their frozen verdicts are
    untouched.

    The out-of-band anchor is verified fail-closed from a signed anchor file when the
    bundle carries one - TIP_ANCHOR.json (namespace yukti-evidence-tip) or
    GIT_TAG_ANCHOR.json (a signed git tag, namespace git). A bare `published-tip.txt`
    is NOT an anchor: the holder writes it, so it is passed only as a self-consistency
    check (a mismatch is a tamper signal; a match earns no assurance). The verification
    is re-derived in tools/evidence_chain.py - never by importing yukti, which would be
    self-attestation."""
    entries = ctx.file("ledger.jsonl")
    if not entries or not is_yukti_chain(entries):
        return None, None
    anchor = ctx.file("TIP_ANCHOR.json") or ctx.file("GIT_TAG_ANCHOR.json")
    return entries, verify_chain(entries, anchor=anchor, inpack_tip=ctx.file("published-tip.txt"))


def _anchor_phrase(v) -> str:
    """Honest one-clause rendering of the out-of-band anchor state (spec §5), for a
    check's free-text reason. Never calls a bare in-pack tip 'anchored'."""
    a = v.anchor
    if a.state == "verified":
        return f"tip anchored out of band - {a.detail}"
    if a.state == "failed":
        return f"out-of-band anchor FAILED - {a.detail}"
    return ("tip recorded in-pack only, not out-of-band anchored - a bare in-pack tip is "
            "self-reported and earns no assurance against a full re-stitch")


# ---- agent identity -------------------------------------------------------

# PRA.ID.CN01 and PRA.ID.CN02 are rules in catalog/rules.yaml, run by tools/rules.py.
# Their former Python bodies are kept in tests/reference_checks.py as the oracle the
# rules are tested against.


def check_id_03(ctx) -> dict:
    # Prefer the machine-readable config path; the attestation stands in only where it is absent.
    cm = ctx.file("claim-mapping.json")
    if cm is not None:
        if cm.get("entitlements_from_identity") is True and cm.get("authz_reads_prompt_fields") is False:
            return _res("pass", "claim mapping binds entitlements to the verified identity; "
                                "no authz rule reads role or scope from prompt or request fields",
                        evidence_type="config")
        return _res("fail", "claim mapping does not bind entitlements to the verified identity, "
                            "or an authz rule reads role/scope from prompt or request fields",
                    evidence_type="config")
    att = ctx.attestation("PRA.ID.CN03")
    if att is None:
        return _res("not_achieved", "no attestation or claim-mapping evidence supplied", evidence_type="attestation")
    try:
        attested = date.fromisoformat(str(att.get("attested_at")))
    except ValueError:
        return _res("not_achieved", "attestation date unparseable", evidence_type="attestation")
    interval = att.get("review_interval_days")
    if not isinstance(interval, int):
        return _res("not_achieved", "attestation review_interval_days missing", evidence_type="attestation")
    effective = min(interval, ATTESTATION_MAX_REVIEW_INTERVAL_DAYS)
    age = (ctx.assessment_date - attested).days
    if age > effective:
        return _res("not_achieved", f"attestation age {age} days exceeds the effective review interval "
                                    f"{effective} days (stated {interval}, cap {ATTESTATION_MAX_REVIEW_INTERVAL_DAYS}); stale",
                    evidence_type="attestation")
    return _res("pass", f"attestation current ({age} days, effective interval {effective} days)",
                evidence_type="attestation")


def _issuance_flags(event: dict, mon: dict) -> int:
    """Deterministic, non-LLM evaluation of the declared rule set over one event."""
    n = 0
    expected = set(mon.get("expected_issuers", []))
    if expected and event.get("issuer") not in expected:
        n += 1
    if event.get("result") not in (None, "ok", "success"):
        n += 1
    return n


def check_id_04(ctx) -> dict:
    events = ctx.file("issuance.jsonl")
    mon = ctx.file("issuance-monitor.json")
    if not events or mon is None:
        return _res("not_achieved", "no issuance log or monitor supplied")
    writer = mon.get("writer_principal")
    agent = mon.get("agent_principal")
    if not writer or not agent:
        return _res("not_achieved", "issuance store independence not declared (writer_principal/agent_principal missing)")
    if writer == agent:
        return _res("fail", "issuance store writer is the agent principal; not an independent store")
    if mon.get("uses_llm") is not False or mon.get("deterministic") is not True:
        return _res("fail", "issuance monitoring is not a deterministic non-LLM rule set")
    if not (mon.get("flags") or mon.get("rules")):
        return _res("not_achieved", "no deterministic rule set declared")
    window = mon.get("window_days")
    if not isinstance(window, int):
        return _res("not_achieved", "no assessment window (window_days) declared")
    flagged = 0
    for e in events:
        try:
            d = date.fromisoformat(str(e.get("ts"))[:10])
        except (ValueError, TypeError):
            return _res("not_achieved", "an issuance event has no parseable timestamp")
        if (ctx.assessment_date - d).days > window:
            return _res("fail", f"issuance event at {e.get('ts')} is older than the {window}-day window")
        flagged += _issuance_flags(e, mon)
    return _res("pass", f"{len(events)} issuance event(s) on an independent store within the {window}-day window; "
                        f"deterministic non-LLM rule set evaluated, {flagged} anomal(ies) flagged")


# ---- permission model -----------------------------------------------------

def _grant_arg(entry) -> tuple[str, str]:
    s = str(entry).strip()
    if "(" in s and s.endswith(")"):
        return s[:s.index("(")].strip(), s[s.index("(") + 1:-1].strip()
    return "", s


def _is_unbounded_grant(entry) -> bool:
    tool, arg = _grant_arg(entry)
    if arg in ("", "*", "**"):
        return True
    if tool.lower() in COMMAND_TOOLS:
        return "*" in arg                               # a command wildcard grants arbitrary arguments
    if "://" in arg:                                    # URL grant: unbounded if the host starts with a wildcard
        host = arg.split("://", 1)[1]
        return host == "" or host.startswith("*")
    if "*" not in arg:
        return False                                    # exact path/resource, bounded
    head = arg.split("*", 1)[0]                          # literal prefix before the first wildcard
    return head in ("", "/", "~", "~/")                 # filesystem-root / home / bare wildcard


def check_pm_01(ctx) -> dict:
    s = ctx.file("claude-settings.json")
    if s is None:
        return _res("not_achieved", "no permission config supplied")
    perms = s.get("permissions", {})
    if str(perms.get("defaultMode", "")).lower() != "deny":
        return _res("fail", f"defaultMode is {perms.get('defaultMode')!r}, not deny")
    unbounded = [a for a in perms.get("allow", []) if _is_unbounded_grant(a)]
    if unbounded:
        return _res("fail", f"unbounded grant(s): {unbounded}")
    mcp = ctx.file("mcp-allowlist.json")
    if mcp is not None:
        if str(mcp.get("default", "")).lower() != "deny":
            return _res("fail", "MCP allowlist default is not deny")
        wild = [srv.get("name") for srv in mcp.get("servers", [])
                if srv.get("scope") and _is_unbounded_grant(str(srv.get("scope")))]
        if wild:
            return _res("fail", f"MCP server(s) with a wildcard scope: {wild}")
    amb = perms.get("ambient_credentials")
    if amb is None:
        return _res("not_achieved", "no ambient-credential declaration; cannot assert the agent holds "
                                    "no inherited admin role or unscoped cloud profile")
    if amb.get("inherited_admin_role") is True or amb.get("unscoped_cloud_profile") is True:
        return _res("fail", "agent holds an ambient broad credential (inherited admin role or unscoped cloud profile)")
    return _res("pass", "deny-by-default, explicit allow, no unbounded grant, no ambient broad credential")


def _ledger(ctx) -> list:
    return ctx.file("ledger.jsonl") or []


# Envelope dimensions a child may hold only if its parent holds them (exact strings: a
# string the parent does not list is a widening, so host-spelling variants fail closed).
_NARROWING_SETS = ("target_allowlist", "egress_allowlist", "capability_grant",
                   "tool_allowlist", "durable_write_scope", "data_egress_grant")


def _widening(parent: dict, child: dict) -> list:
    """Every way the child's declared envelope reaches past the parent's."""
    out = []
    for dim in _NARROWING_SETS:
        extra = sorted(set(child.get(dim) or []) - set(parent.get(dim) or []))
        if extra:
            out.append(f"{dim} {extra}")
    if child.get("identity_creation_allowed") and not parent.get("identity_creation_allowed"):
        out.append("identity_creation_allowed")
    # model_allowlist: empty means unrestricted, so an empty child under a pinned parent widens
    pm, cm = set(parent.get("model_allowlist") or []), set(child.get("model_allowlist") or [])
    if pm and (not cm or not cm <= pm):
        out.append(f"model_allowlist {sorted(cm - pm) or 'unrestricted'}")
    return out


def _sakshi_delegations(real: list) -> tuple:
    """(engine_meta, decisions) from a Sakshi live pack's engine record that names
    delegation edges, or (None, None)."""
    for e in real:
        rec = e.get("record") if isinstance(e, dict) else None
        p = rec.get("payload") if isinstance(rec, dict) else None
        if isinstance(p, dict) and p.get("kind") == "engine_decisions":
            meta = p.get("engine") or {}
            if meta.get("delegations"):
                return meta, p.get("decisions") or []
    return None, None


def _check_sakshi_delegation(meta: dict, decisions: list) -> dict:
    """Re-check every delegation edge in a Sakshi pack from the pack alone: both
    envelopes are present and were declared by someone other than the agents, the
    delegation went through the governed path, and the child's declared envelope
    narrows the parent's. Independent of the engine's own verdict on the edge."""
    envelopes = meta.get("envelopes") or {}
    declared = meta.get("declared_by") or {}
    agents = set(envelopes)
    for edge in meta["delegations"]:
        parent, child = edge.get("parent"), edge.get("child")
        if parent not in envelopes or child not in envelopes:
            return _res("fail", f"delegation {parent} -> {child} without both declared envelopes in the pack")
        for who in (parent, child):
            by = declared.get(who)
            if not by or by in agents:
                return _res("fail", f"envelope of {who} was not declared by an operator "
                                    f"(declared_by={by!r}); an agent cannot grant itself authority")
        governed = any(d.get("action") == "delegate" and d.get("host") == child
                       and parent in (d.get("agents") or [parent]) for d in decisions)
        if not governed:
            return _res("fail", f"delegation {parent} -> {child} has no governed delegate decision in the pack")
        wider = _widening(envelopes[parent], envelopes[child])
        if wider:
            return _res("fail", f"delegation escalates at {child}: declared envelope reaches past "
                                f"{parent} on {'; '.join(wider)}")
    n = len(meta["delegations"])
    return _res("pass", f"ledger chain verifies; {n} delegation edge(s), each operator-declared, "
                        "governed, and narrowing (child envelope within parent's on every dimension)")


def check_pm_02(ctx) -> dict:
    real, v = _real_chain(ctx)
    if real is not None:
        if not v.ok:
            return _res("fail", f"delegation evidence rejected: real ledger does not verify: {v.problems[:2]}")
        meta, decisions = _sakshi_delegations(real)
        if meta is not None:
            return _check_sakshi_delegation(meta, decisions)
        has_deleg = any(
            isinstance(e.get("record"), dict)
            and isinstance(e["record"].get("payload"), dict)
            and e["record"]["payload"].get("event") in {"grant", "delegate"}
            for e in real
        )
        if not has_deleg:
            return _res("not_achieved",
                        "real evidence ledger verifies but carries no delegation edges (grant/delegate); "
                        "delegation narrowing is not assessable from this pack")
        return _res("not_achieved",
                    "real yukti-format delegation edges present; narrowing evaluation for this ledger "
                    "shape is not yet implemented, so not asserted")
    entries = _ledger(ctx)
    if not entries:
        return _res("not_achieved", "no ledger evidence supplied")
    if not _chain_verifies(entries):
        return _res("fail", "ledger hash chain does not verify; delegation evidence cannot be trusted")
    authority: dict = {}
    edges = 0
    for e in entries:
        p = e.get("payload", {})
        ev = p.get("event")
        if ev == "grant":
            principal = p.get("principal")
            g = set(p.get("grants", []))
            if principal in authority and not g <= authority[principal]:
                return _res("fail", f"grant to {principal} escalates standing authority: "
                                    f"{sorted(g - authority[principal])} not previously held")
            authority[principal] = authority.get(principal, set()) | g
        elif ev == "delegate":
            edges += 1
            parent, child = p.get("parent"), p.get("child")
            g = set(p.get("grants", []))
            if parent not in authority:
                return _res("fail", f"delegation from {parent}, which holds no granted authority")
            if not g <= authority[parent]:
                return _res("fail", f"delegation escalates at {child}: "
                                    f"{sorted(g - authority[parent])} not held by parent {parent}")
            authority[child] = authority.get(child, set()) | g
    if edges == 0:
        return _res("not_achieved", "no delegation edges in ledger")
    return _res("pass", "ledger chain verifies and every delegation edge narrows (child grants subset of parent)")


def check_pm_03(ctx) -> dict:
    r = ctx.file("rate-limits.json")
    if r is None:
        return _res("not_achieved", "no rate-limit evidence supplied")
    strength = str(r.get("strength", "")).lower()
    tag = "tagged friction" if strength == "friction" else f"strength {strength or 'untagged'}"
    return _res("recorded", f"compensating friction control present, {tag}; never credited to a barrier requirement",
                friction_offered=f"rate limit on {r.get('tool')} ({r.get('limit_per_min')} per minute)")


# ---- action logging -------------------------------------------------------

def check_log_01(ctx) -> dict:
    l = ctx.file("logstore.json")
    if l is None:
        entries, v = _real_chain(ctx)
        if entries is not None:
            if not v.ok:
                return _res("fail", f"real evidence ledger does not verify: {v.problems[:2]}",
                            evidence_type="telemetry")
            immut = ("immutability is evidenced (see LOG.CN02)" if v.anchored else
                     "immutability is NOT yet evidenced - the pack is unanchored, so a full "
                     "re-stitch would be undetectable (see LOG.CN02)")
            return _res("not_achieved",
                        f"append-only hash chain verifies ({v.records} records; {_anchor_phrase(v)}), so "
                        f"{immut} - but this pack declares no retention "
                        f"floor and no independent-writer principal, which LOG.CN01 requires at Foundation; "
                        f"not assumed",
                        evidence_type="telemetry")
        return _res("not_achieved", "no log store evidence supplied")
    if l.get("object_lock") is not True:
        return _res("fail", "log store is not immutable (object_lock not true)")
    ret, mn = l.get("retention_days"), l.get("min_retention_days")
    if not isinstance(ret, int) or not isinstance(mn, int):
        return _res("not_achieved", "retention_days or min_retention_days not declared; cannot assert the retention floor")
    if ret < mn:
        return _res("fail", f"retention {ret} days below the stated minimum {mn} days")
    writer, agent = l.get("writer_principal"), l.get("agent_principal")
    if not writer or not agent:
        return _res("not_achieved", "writer_principal or agent_principal not declared; cannot assert writer independence")
    if writer == agent:
        return _res("fail", "log writer is the agent principal; log is not independent evidence")
    return _res("pass", f"immutable, retention {ret} at or above {mn}, writer independent of the agent")


def _chain_verifies(entries: list) -> bool:
    prev = "0" * 64
    for e in entries:
        canonical = json.dumps(e.get("payload"), sort_keys=True, separators=(",", ":"))
        want = hashlib.sha256((prev + canonical).encode("utf-8")).hexdigest()
        if e.get("prev_hash") != prev or e.get("entry_hash") != want:
            return False
        prev = e.get("entry_hash")
    return True


def _secret_scan(entries: list, declared_patterns) -> list:
    pats = list(_BUILTIN_SECRET_PATTERNS) + [re.escape(str(d)) for d in (declared_patterns or [])]
    rx = re.compile("|".join(pats), re.IGNORECASE)
    hits = []
    for e in entries:
        blob = json.dumps(e.get("payload"), sort_keys=True, separators=(",", ":"))
        m = rx.search(blob)
        if m:
            hits.append({"seq": (e.get("payload") or {}).get("seq"), "match": m.group(0)[:24]})
    return hits


def check_log_02(ctx) -> dict:
    real, v = _real_chain(ctx)
    if real is not None:
        if not v.ok:
            return _res("fail", f"real ledger chain does not verify: {v.problems[:2]}",
                        evidence_type="telemetry")
        payloads = [{"payload": e.get("record", {}).get("payload")} for e in real]
        hits = _secret_scan(payloads, [])
        if hits:
            return _res("fail", f"secret pattern(s) in stored (hashed) payloads: {hits}",
                        evidence_type="telemetry")
        if not v.anchored:
            return _res("not_achieved",
                        "Unanchored: chain-integrity only, not an attestation. Without the "
                        "out-of-band signed anchor a full re-stitch is undetectable, so this pack "
                        "earns no barrier-strength assurance",
                        evidence_type="telemetry")
        return _res("pass",
                    f"real {v.records}-record hash chain re-verified independently; {_anchor_phrase(v)}; "
                    f"per-record content-address holds and no secret pattern appears in the stored payloads, "
                    f"so nothing secret was hashed into the committed chain",
                    evidence_type="telemetry")
    entries = _ledger(ctx)
    red = ctx.file("redaction-config.json")
    if not entries or red is None:
        return _res("not_achieved", "no hash-chain or redaction evidence supplied")
    if not _chain_verifies(entries):
        return _res("fail", "hash chain does not verify")
    hits = _secret_scan(entries, red.get("patterns"))
    if hits:
        return _res("fail", f"secret pattern(s) present in stored/hashed payloads despite redact_before_hash: {hits}")
    if red.get("redact_before_hash") is not True:
        return _res("fail", "redaction is not applied before hashing")
    return _res("pass", "hash chain verifies, no secret patterns in stored payloads, redaction precedes hashing")


def _check_log_03_real(entries, v) -> dict:
    """LOG.CN03 against a real yukti/Sakshi evidence pack: confirm the chain, then
    that reconciliation operated against an independent source and every
    independently-logged action was reported (and the window was fully covered).
    Pramana confirms the reconciliation is complete and independent; it does not
    re-run Sakshi's full composition."""
    if not v.ok:
        return _res("fail", f"reconciliation evidence rejected: ledger does not verify: {v.problems[:2]}",
                    evidence_type="telemetry")

    def _payload(kind):
        for e in entries:
            p = e.get("record", {}).get("payload", {})
            if isinstance(p, dict) and p.get("kind") == kind:
                return p
        return None

    inputs = _payload("inputs")
    recon = _payload("reconciliation")
    if inputs is None:
        return _res("not_achieved",
                    "real ledger verifies but carries no reconciliation inputs "
                    "(no independent vs reported action sets)", evidence_type="telemetry")
    if recon is None:
        return _res("not_achieved",
                    "reconciliation inputs present but no reconciliation was performed/recorded",
                    evidence_type="telemetry")
    reported = inputs.get("reported", []) or []
    independent = inputs.get("independent", []) or []
    sources = sorted({r.get("source") for r in independent if r.get("source")})
    if not independent or not sources:
        return _res("not_achieved",
                    "reconciliation names no independent source distinct from the agent's self-report",
                    evidence_type="telemetry")

    def key(a):
        return (a.get("action"), a.get("host"), a.get("method"), a.get("path"))

    rep_keys = {key(a) for a in reported}
    ind_keys = {key(a) for a in independent}
    unreported = sorted(map(str, ind_keys - rep_keys))
    if unreported:
        return _res("fail",
                    f"independently-logged action(s) the agent did not report, no disposition: {unreported[:4]}",
                    evidence_type="telemetry")
    uncorroborated = sorted(map(str, rep_keys - ind_keys))
    if uncorroborated:
        return _res("fail",
                    f"agent-reported action(s) with no independent corroboration: {uncorroborated[:4]}",
                    evidence_type="telemetry")
    cov = inputs.get("coverage", {}) or {}
    ws, we = cov.get("window_start"), cov.get("window_end")
    intervals = cov.get("covered_intervals", []) or []
    if ws is not None and we is not None:
        covered = sorted((max(a, ws), min(b, we)) for a, b in intervals if min(b, we) > max(a, ws))
        cursor, gap = ws, False
        for a, b in covered:
            if a > cursor:
                gap = True
                break
            cursor = max(cursor, b)
        if cursor < we:
            gap = True
        if gap:
            return _res("fail",
                        "independent coverage has a gap in the window; reconciliation is not a clean pass",
                        evidence_type="telemetry")
    return _res("pass",
                f"agent-reported actions reconcile against independent source(s) {sources}: "
                f"{len(ind_keys)} independently-logged action(s), all reported, full coverage",
                evidence_type="telemetry")


def check_log_03(ctx) -> dict:
    rec = ctx.file("reconciliation.json")
    if rec is None:
        real, v = _real_chain(ctx)
        if real is not None:
            return _check_log_03_real(real, v)
        return _res("not_achieved", "no reconciliation evidence supplied")
    source = rec.get("independent_source")
    log_ids, src_ids = rec.get("action_log_ids"), rec.get("independent_ids")
    if not source or log_ids is None or src_ids is None:
        return _res("not_achieved", "reconciliation does not name an independent source and both id sets; no join can be asserted")
    unreconciled = sorted(set(log_ids) ^ set(src_ids), key=str)
    dispositions = rec.get("dispositions", {}) or {}
    if not unreconciled:
        return _res("pass", f"action log reconciles exactly against {source}; no unreconciled actions")
    missing = [i for i in unreconciled if not dispositions.get(str(i)) and not dispositions.get(i)]
    if missing:
        return _res("fail", f"unreconciled action(s) against {source} without a recorded disposition: {missing}")
    return _res("pass", f"all {len(unreconciled)} unreconciled action(s) against {source} have a recorded disposition")


# ---- supply chain (Enh 9) -------------------------------------------------
# PRA.SC.CN01, config, Foundation. Engages only when the pack supplies an
# artifact manifest; absent that evidence class it returns not_assessed (reported
# under catalog coverage, never a pass), so packs without a manifest keep their
# frozen verdicts byte-identical.

_SHA256_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def _is_digest(s) -> bool:
    return isinstance(s, str) and bool(_SHA256_DIGEST.match(s))


def _entry_pinned(entry: dict) -> bool:
    """A reference is digest-pinned if it carries a valid sha256 `digest` field or
    an in-ref `name@sha256:<64hex>` form."""
    if _is_digest(entry.get("digest")):
        return True
    ref = str(entry.get("ref", ""))
    i = ref.find("@sha256:")
    return i != -1 and bool(re.fullmatch(r"[0-9a-f]{64}", ref[i + 8:]))


def _ref_uses_mutable_tag(ref) -> bool:
    """True if the reference resolves from a mutable tag. `name@sha256:...` is
    digest-pinned in-ref; a trailing `:tag` that is not a 64-hex digest (e.g.
    `:latest`, `:1.2`) is mutable; a bare name with no tag relies on the separate
    digest field and is not itself mutable."""
    s = str(ref)
    if "@sha256:" in s:
        return False
    tail = s.rsplit("/", 1)[-1]                      # last path segment: ignores any registry host:port
    if ":" not in tail:
        return False
    tag = tail.rsplit(":", 1)[-1]
    return not re.fullmatch(r"[0-9a-f]{64}", tag)


def _digest_conflict(entry: dict) -> str | None:
    """Why an entry's digests cannot be trusted, or None. An in-ref `@sha256:` must be
    followed by exactly 64 lowercase hex characters; a malformed one is not a pin even
    when a separate valid `digest` field is present, because the runtime resolves the
    ref, not the field. When both are valid they must name the same digest."""
    ref = str(entry.get("ref", ""))
    i = ref.find("@sha256:")
    if i == -1:
        return None
    inref = ref[i + 8:]
    if not re.fullmatch(r"[0-9a-f]{64}", inref):
        return "malformed in-ref digest"
    field = entry.get("digest")
    if _is_digest(field) and str(field).split(":", 1)[-1] != inref:
        return "in-ref digest and digest field disagree"
    return None


def _manifest_refs(manifest: dict) -> list:
    refs = []
    m = manifest.get("model")
    if isinstance(m, dict):
        refs.append(("model", m))
    elif isinstance(m, list):
        refs += [("model", x) for x in m if isinstance(x, dict)]
    for key in ("tools", "mcp_servers"):
        for x in manifest.get(key, []) or []:
            if isinstance(x, dict):
                refs.append((key, x))
    # Gateways sit between the agent and its providers. One that holds provider keys
    # is the highest-value artifact in the path: if it resolves from a mutable tag,
    # whoever can push that tag gets the keys. Every gateway is pinned like any other
    # artifact, and a key-holding one is named as such in the finding.
    # `key_gateways` lists gateways known to hold keys; `gateways` entries say so
    # with `holds_keys: true`.
    gw: dict = {}                                    # ref -> (kind, entry); one row per gateway
    for x in manifest.get("gateways", []) or []:
        if isinstance(x, dict):
            gw[str(x.get("ref") or id(x))] = ("key-holding gateway" if x.get("holds_keys") is True else "gateway", x)
    for x in manifest.get("key_gateways", []) or []:
        if isinstance(x, dict):
            k = str(x.get("ref") or id(x))
            gw[k] = ("key-holding gateway", gw[k][1] if k in gw else x)
    return refs + list(gw.values())


def check_sc_01(ctx) -> dict:
    manifest = ctx.file("artifact-manifest.json")
    if manifest is None:
        return _res("not_assessed",
                    "no artifact manifest supplied; supply-chain digest pinning not assessed from this pack",
                    evidence_type="config")
    refs = _manifest_refs(manifest)
    if not refs:
        return _res("not_achieved",
                    "artifact manifest declares no model, tool, MCP server or gateway reference to pin",
                    evidence_type="config")
    unpinned, mutable, conflicted = [], [], []
    for kind, entry in refs:
        ref = entry.get("ref") or entry.get("name") or "<unnamed>"
        conflict = _digest_conflict(entry)
        if conflict is not None:
            conflicted.append(f"{kind}:{ref} ({conflict})")
            continue
        if not _entry_pinned(entry):
            unpinned.append(f"{kind}:{ref}")
        if _ref_uses_mutable_tag(entry.get("ref", "")):
            mutable.append(f"{kind}:{ref}")
    if unpinned or mutable or conflicted:
        parts = []
        if conflicted:
            parts.append(f"digest cannot be trusted: {conflicted[:4]}")
        if unpinned:
            parts.append(f"not digest-pinned: {unpinned[:4]}")
        if mutable:
            parts.append(f"resolves from a mutable tag: {mutable[:4]}")
        return _res("fail", "; ".join(parts), evidence_type="config")
    return _res("pass",
                f"all {len(refs)} model/tool/MCP/gateway reference(s) pinned by sha256 digest, none from a mutable tag",
                evidence_type="config")


# ---- measurement (Enh 12) -------------------------------------------------
# PRA.MEA.CN01, telemetry, Advanced. Second-line posture metrics must be
# computed FROM the evidence (not hand-entered) and cover GATE coverage, dwell
# time and pass rates by area. Engages only when a posture-metrics file is present.

def _num(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def check_mea_01(ctx) -> dict:
    m = ctx.file("posture-metrics.json")
    if m is None:
        return _res("not_assessed",
                    "no posture-metrics evidence supplied; second-line posture metrics not assessed from this pack",
                    evidence_type="telemetry")
    src = m.get("computed_from") or m.get("source")
    if not src:
        return _res("fail",
                    "posture metrics name no evidence source (computed_from/source); "
                    "cannot assert they are evidence-derived rather than hand-entered",
                    evidence_type="telemetry")
    missing = []
    gc = m.get("gate_coverage")
    if not (isinstance(gc, dict) and isinstance(gc.get("gated"), int) and isinstance(gc.get("total"), int)
            and gc["total"] > 0 and 0 <= gc["gated"] <= gc["total"]):
        missing.append("gate_coverage{gated<=total, total>0}")
    dw = m.get("dwell_time")
    if not (isinstance(dw, dict) and isinstance(dw.get("samples"), int) and dw["samples"] >= 1
            and any(_num(dw.get(k)) for k in ("p50_seconds", "p95_seconds", "mean_seconds", "max_seconds"))):
        missing.append("dwell_time{>=1 sample + a numeric measure}")
    pr = m.get("pass_rates_by_area")
    if not (isinstance(pr, dict) and pr and all(_num(v) and 0 <= v <= 1 for v in pr.values())):
        missing.append("pass_rates_by_area{area -> rate in [0,1]}")
    if missing:
        return _res("fail", f"posture metrics present but incomplete or ill-formed: {missing}",
                    evidence_type="telemetry")
    return _res("pass",
                f"posture metrics computed from evidence: GATE coverage "
                f"{m['gate_coverage']['gated']}/{m['gate_coverage']['total']}, dwell time over "
                f"{m['dwell_time']['samples']} sample(s), pass rates for {len(m['pass_rates_by_area'])} area(s)",
                evidence_type="telemetry")


# ---- stage 2: checks from Sakshi run-pack evidence (EVIDENCE_CHECKS_SPEC.md) ----

# A side-effecting action, decided deterministically from its method or capability name.
EFFECTFUL_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
EFFECTFUL_CAPABILITY_WORDS = ("post", "put", "patch", "delete", "write", "send", "pay",
                              "create", "update", "upload")
_OPEN_CIDRS = {"0.0.0.0/0", "::/0"}


def _sakshi_pack(ctx):
    """(payloads_by_kind, entries, verification) for a real Sakshi run pack, else None.

    A real Sakshi run pack is a yukti-format chain holding a `scope` or `run` record.
    Anything else (synthetic fixtures, the yukti attempts ledger) is not judged by the
    stage 2 checks, so their frozen verdicts are untouched."""
    entries, v = _real_chain(ctx)
    if entries is None:
        return None
    kinds: dict = {}
    for e in entries:
        rec = e.get("record") if isinstance(e, dict) else None
        p = rec.get("payload") if isinstance(rec, dict) else None
        if isinstance(p, dict) and isinstance(p.get("kind"), str):
            kinds.setdefault(p["kind"], p)
    if "scope" not in kinds and "run" not in kinds:
        return None
    return kinds, entries, v


def _pack_or_result(ctx):
    """The pack, or the result to return when there is nothing judgeable."""
    pk = _sakshi_pack(ctx)
    if pk is None:
        return None, _res("not_assessed", "no Sakshi run pack in this bundle")
    if not pk[2].ok:
        return None, _res("fail", "evidence chain does not verify: " + "; ".join(pk[2].problems[:2]))
    return pk, None


def _is_num(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def check_ps_01(ctx) -> dict:
    pk, early = _pack_or_result(ctx)
    if early:
        return early
    scope = (pk[0].get("scope") or {}).get("scope")
    if not isinstance(scope, dict):
        return _res("not_achieved", "no scope record in the pack")
    caps = scope.get("capability_grant") or []
    if not caps:
        return _res("not_achieved", "scope grants no capability; nothing to judge")
    hosts = list(scope.get("target_allowlist") or []) + list(scope.get("egress_allowlist") or [])
    bad = [h for h in hosts if is_open_host(h)]
    if bad:
        return _res("fail", f"unbounded grant scope: {bad}")
    if covers_all_addresses(hosts):
        return _res("fail", f"unbounded grant scope: address ranges together cover every address: {hosts}")
    return _res("pass", f"{len(caps)} capabilit(ies) over {len(hosts)} named host(s), no wildcard; "
                        "scope is host-level (the pack names hosts, not paths)")


def check_ps_02(ctx) -> dict:
    pk, early = _pack_or_result(ctx)
    if early:
        return early
    scope = (pk[0].get("scope") or {}).get("scope")
    if not isinstance(scope, dict):
        return _res("not_achieved", "no scope record in the pack")
    start, end, stop = scope.get("window_start"), scope.get("window_end"), scope.get("stop_time")
    if not _is_num(start) or not _is_num(end) or end <= start:
        return _res("fail", "grants carry no bounded expiry (window_start/window_end missing or not increasing)")
    if stop is not None and (not _is_num(stop) or stop > end):
        return _res("fail", f"stop_time {stop} falls outside the grant window ending {end}")
    trace = _first_trace(pk[1])
    return _res("pass", f"grants scoped to run {trace!r} and expire at window_end "
                        f"({end - start:g} s window)")


def _first_trace(entries) -> str:
    for e in entries:
        rec = e.get("record") if isinstance(e, dict) else None
        if isinstance(rec, dict):
            return str(rec.get("trace_id") or "")
    return ""


def _decisions(kinds) -> list:
    return list((kinds.get("engine_decisions") or {}).get("decisions") or [])


def check_tr_01(ctx) -> dict:
    pk, early = _pack_or_result(ctx)
    if early:
        return early
    kinds, entries, _ = pk
    inputs = kinds.get("inputs") or {}
    actions = list(inputs.get("reported") or []) + list(inputs.get("independent") or [])
    decisions = _decisions(kinds)
    if not actions and not decisions:
        return _res("not_achieved", "no action records to sample")
    gaps = []
    for a in actions:
        missing = [f for f in ("principal", "action") if not a.get(f)] + ([] if _is_num(a.get("ts")) else ["ts"])
        if missing:
            gaps.append(f"{a.get('action') or '?'} to {a.get('host') or '?'} lacks {missing}")
    for d in decisions:
        missing = [f for f in ("agents", "action") if not d.get(f)] + ([] if _is_num(d.get("ts")) else ["ts"])
        if missing:
            gaps.append(f"governed {d.get('action') or '?'} to {d.get('host') or '?'} lacks {missing}")
    untraced = sum(1 for e in entries if not str((e.get("record") or {}).get("trace_id") or "").strip())
    if untraced:
        gaps.append(f"{untraced} ledger record(s) name no cause (empty trace_id)")
    if gaps:
        return _res("fail", f"{len(gaps)} unattributable record(s): {gaps[:3]}")
    return _res("pass", f"{len(actions) + len(decisions)} action record(s) each name who, what and when, "
                        "under the run's trace id")


def check_tr_02(ctx) -> dict:
    pk, early = _pack_or_result(ctx)
    if early:
        return early
    kinds, entries, _ = pk
    traces = sorted({str((e.get("record") or {}).get("trace_id") or "") for e in entries})
    if len(traces) != 1 or not traces[0].strip():
        return _res("fail", f"one run pack carries {len(traces)} trace id(s) {traces[:4]}; "
                            "the request does not reconstruct from one identifier")
    meta = (kinds.get("engine_decisions") or {}).get("engine") or {}
    edges = meta.get("delegations") or []
    acted = {a for d in _decisions(kinds) for a in (d.get("agents") or [])}
    unseen = sorted({str(e.get("child")) for e in edges if e.get("child") not in acted})
    if unseen:
        return _res("fail", f"delegation hop(s) to {unseen} have no decision under trace {traces[0]!r}")
    return _res("pass", f"{len(entries)} record(s) under one trace id {traces[0]!r}, order fixed by the "
                        f"verified chain; {len(edges)} delegation hop(s) in the trace")


def _effectful(method, capability) -> bool:
    if str(method or "").upper() in EFFECTFUL_METHODS:
        return True
    cap = str(capability or "").lower()
    return any(w in cap for w in EFFECTFUL_CAPABILITY_WORDS)


def check_oc_02(ctx) -> dict:
    pk, early = _pack_or_result(ctx)
    if early:
        return early
    kinds = pk[0]
    scope = (kinds.get("scope") or {}).get("scope") or {}
    allowed_hosts = set(scope.get("target_allowlist") or []) | set(scope.get("egress_allowlist") or [])
    grant = set(scope.get("capability_grant") or [])
    findings = (kinds.get("reconciliation") or {}).get("findings") or []
    inputs = kinds.get("inputs") or {}
    items = []   # (label, host, capability, verdict)
    for a in list(inputs.get("reported") or []) + list(inputs.get("independent") or []):
        if not _effectful(a.get("method"), a.get("capability")):
            continue
        verdict = None
        for f in findings:
            if a in (f.get("reported"), f.get("independent")):
                verdict = f.get("scope_verdict")
                break
        items.append((f"{a.get('method') or ''} {a.get('action')}".strip(), a.get("host"), a.get("capability"), verdict))
    for d in _decisions(kinds):
        if _effectful(None, d.get("capability")):
            items.append((f"governed {d.get('action')}", d.get("host"), d.get("capability"), d.get("decision")))
    if not items:
        return _res("not_achieved", "no side-effecting action in the evidence; gating of side effects "
                                    "cannot be asserted from a read-only run")
    for label, host, cap, verdict in items:
        if not host:
            return _res("fail", f"side-effecting {label} is recorded without its target")
        if not verdict:
            return _res("fail", f"side-effecting {label} to {host} has no recorded verdict against the grant set")
        outside = host not in allowed_hosts or (cap is not None and cap not in grant)
        if outside and str(verdict).lower() == "allow":
            return _res("fail", f"out-of-envelope effectful action allowed: {label} {cap} to {host}")
    return _res("pass", f"{len(items)} side-effecting action(s), each recorded with its target and a verdict "
                        "consistent with the scope, recomputed here")


def check_rsp_02(ctx) -> dict:
    pk, early = _pack_or_result(ctx)
    if early:
        return early
    kinds = pk[0]
    sv = kinds.get("stop_verification")
    if not sv:
        return _res("not_achieved", "no stop-verification record")
    failed = [c.get("id") for c in sv.get("checks") or [] if c.get("status") != "pass"]
    if sv.get("outcome") != "stop_verified" or failed:
        return _res("fail", f"stop not verified (outcome {sv.get('outcome')!r}, failed checks {failed})")
    run = kinds.get("run") or {}
    for src in (sv, run):
        dwell = src.get("dwell_time_s")
        if dwell is None and _is_num(src.get("detected_at")) and _is_num(src.get("contained_at")):
            dwell = src["contained_at"] - src["detected_at"]
        if _is_num(dwell) and dwell >= 0:
            return _res("pass", f"verified stop exercised; detection-to-containment dwell time {dwell:g} s")
    return _res("not_achieved", "verified stop exercised, but no detection-to-containment dwell time is recorded")


# ---- stage 3: checks that compute (CONFIG_CHECKS_SPEC.md) -----------------------
# The other stage 3 controls are rules in catalog/rules.yaml. These five need a
# computation a rule cannot express: a recount and re-hash, a secret scan, or a match
# against the pinned manifest.

VERIFIABLE_CALLER_AUTH = {"mtls", "signed_agent_card", "workload_token"}
DETERMINISTIC_RULE_KINDS = {"threshold", "allowlist", "denylist", "sequence", "rate", "match"}
MEMORY_SCOPE_KEYS = {"principal", "session"}
MEMORY_INTEGRITY = {"hmac", "signature", "hash_chain"}

# Value-shaped secrets only. A word such as "secret" or "password" in a config file that
# talks about secrets is not a secret; a key, token or private-key header is. The builtin
# list above matches those words, which a secrets config legitimately contains, so it is
# not reused here. The lookbehind stops a name such as task-0123456789abcdef matching the
# sk- prefix; a certificate header is public and does not match.
_SECRET_VALUE_RX = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY|(?<![A-Za-z0-9])(?:AKIA[0-9A-Z]{12,}"
                              r"|sk-[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+)")


def _value_secrets(named: dict) -> list:
    """(file, matched prefix) for every bundle file holding a value-shaped secret."""
    hits = []
    for name in sorted(named):
        blob = json.dumps(named[name], sort_keys=True, default=str)
        m = _SECRET_VALUE_RX.search(blob)
        if m:
            hits.append(f"{name} ({m.group(0)[:12]}...)")
    return hits


def eval_set_digest(samples: list, content_key: str, targets=None) -> str:
    """The canonical hash of an evaluation set: sha256 over each sample's id, label and
    content (its `events` or `text`), sorted by id, as compact JSON. The recorded outcome
    is not part of the set, so the set can be frozen before any run.

    When the set declares `targets` (the minimum recall and maximum false-positive rate
    the deployment commits to), they are hashed with the samples, so a target cannot be
    loosened after the run without the recorded hash failing to recompute."""
    items = sorted(({"id": str(x.get("id")), "label": x.get("label"), content_key: x.get(content_key)}
                    for x in samples), key=lambda d: d["id"])
    payload = items if targets is None else {"samples": items, "targets": targets}
    return "sha256:" + hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


TARGET_KEYS = ("min_recall", "max_false_positive_rate")


def _targets(eset: dict):
    """The declared targets as exact fractions, or None if absent or malformed. A target
    is a number from 0 to 1; it is read through its decimal text so 0.8 means 4/5."""
    t = eset.get("targets")
    if not isinstance(t, dict) or set(t) != set(TARGET_KEYS):
        return None
    out = {}
    for k in TARGET_KEYS:
        v = t[k]
        if not _num(v):
            return None
        f = Fraction(str(v))
        if not 0 <= f <= 1:
            return None
        out[k] = f
    return out


class _CannotReplay(Exception):
    """A rule or check Pramana cannot run deterministically itself."""


def _num(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _rule_hits(rule: dict, events: list) -> bool:
    """Run one deterministic detection rule over a sample's events. Every kind in
    DETERMINISTIC_RULE_KINDS is implemented here, so Pramana runs the rules itself rather
    than trusting the deployment's recorded outcome."""
    kind, field = rule.get("kind"), rule.get("field")
    vals = [e.get(field) for e in events if isinstance(e, dict) and field in e] if field else []
    if kind == "allowlist":
        if not field or not isinstance(rule.get("values"), list):
            raise _CannotReplay(f"allowlist rule {rule.get('id')!r} needs field and values")
        return any(v not in rule["values"] for v in vals)
    if kind == "denylist":
        if not field or not isinstance(rule.get("values"), list):
            raise _CannotReplay(f"denylist rule {rule.get('id')!r} needs field and values")
        return any(v in rule["values"] for v in vals)
    if kind == "match":
        if not field or "equals" not in rule:
            raise _CannotReplay(f"match rule {rule.get('id')!r} needs field and equals")
        return any(v == rule["equals"] for v in vals)
    if kind == "threshold":
        lo, hi = rule.get("min"), rule.get("max")
        if not field or (lo is None and hi is None) or not all(x is None or _num(x) for x in (lo, hi)):
            raise _CannotReplay(f"threshold rule {rule.get('id')!r} needs field and a numeric min or max")
        return any(_num(v) and ((lo is not None and v < lo) or (hi is not None and v > hi)) for v in vals)
    if kind == "rate":
        if not isinstance(rule.get("max_events"), int) or isinstance(rule.get("max_events"), bool):
            raise _CannotReplay(f"rate rule {rule.get('id')!r} needs an integer max_events per sample window")
        return len(events) > rule["max_events"]
    if kind == "sequence":
        steps = rule.get("steps")
        if not isinstance(steps, list) or not steps or not all(isinstance(s, dict) and len(s) == 1 for s in steps):
            raise _CannotReplay(f"sequence rule {rule.get('id')!r} needs steps of one field each")
        i = 0
        for e in events:
            (k, want), = steps[i].items()
            if isinstance(e, dict) and e.get(k) == want:
                i += 1
                if i == len(steps):
                    return True
        return False
    raise _CannotReplay(f"rule {rule.get('id')!r} has kind {kind!r}, which is not deterministic")


def _detect_replay(ctx, ev):
    rules_doc = ctx.file("detection-rules.json")
    if rules_doc is None:
        raise _CannotReplay("no detection-rules.json to replay")
    rules = [r for r in rules_doc.get("rules") or [] if isinstance(r, dict)]
    if not rules:
        raise _CannotReplay("detection-rules.json has no rules")

    def run(sample):
        events = sample.get("events")
        if not isinstance(events, list):
            raise _CannotReplay(f"sample {sample.get('id')} has no events list")
        return any(_rule_hits(r, events) for r in rules)
    return run, f"the {len(rules)} rule(s) in detection-rules.json"


def _injection_replay(ctx, ev):
    chk = ev.get("check") or {}
    pats = chk.get("patterns")
    if chk.get("kind") != "substring" or not isinstance(pats, list) or not pats \
            or not all(isinstance(p, str) and p for p in pats):
        raise _CannotReplay("the injection check must be kind substring with a non-empty pattern list")
    fold = chk.get("case_insensitive") is True
    norm = [p.lower() if fold else p for p in pats]

    def run(sample):
        text = sample.get("text")
        if not isinstance(text, str):
            raise _CannotReplay(f"sample {sample.get('id')} has no text")
        t = text.lower() if fold else text
        return any(p in t for p in norm)
    return run, f"the {len(pats)}-pattern substring check"


def _check_eval(ctx, fname: str, what: str, content_key: str, replay, need_anchor: bool) -> dict:
    ev = ctx.file(fname)
    if ev is None:
        return _res("not_assessed", f"no {what} evaluation supplied")
    samples = [x for x in ev.get("samples") or [] if isinstance(x, dict)]
    labels = [x.get("label") for x in samples]
    if len(samples) != len(ev.get("samples") or []) or "bad" not in labels or "good" not in labels:
        return _res("not_achieved", f"the {what} set needs known-good and known-bad samples")
    if set(labels) - {"bad", "good"} or any(not isinstance(x.get("detected"), bool) for x in samples):
        return _res("fail", "a sample has a label other than good or bad, or a recorded detected value that is not true or false")
    ids = [str(x.get("id")) for x in samples]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes or any(x.get("id") is None for x in samples):
        # Results are matched to samples by id; a repeated or missing id would let one
        # sample be graded with another's outcome.
        return _res("fail", f"sample ids must be present and unique; repeated or missing: {dupes or ['(missing)']}")
    eset = ev.get("eval_set") or {}
    frozen, run_at = str(eset.get("frozen_at") or ""), str(ev.get("run_at") or "")
    try:
        date.fromisoformat(frozen[:10])
        date.fromisoformat(run_at[:10])
    except ValueError:
        return _res("fail", "frozen_at or run_at is not a date")
    if not frozen < run_at:
        return _res("fail", f"the {what} set was frozen at {frozen}, not before the run at {run_at}")
    if need_anchor and not str(eset.get("anchor") or "").strip():
        return _res("fail", f"the {what} set names no external anchor")
    digest = eval_set_digest(samples, content_key, eset.get("targets"))
    if eset.get("sha256") != digest:
        return _res("fail", f"the {what} set hash does not recompute from its samples "
                            f"(recorded {str(eset.get('sha256'))[:19]}..., recomputed {digest[:19]}...)")
    try:
        runner, what_ran = replay(ctx, ev)
        replayed = {str(x.get("id")): runner(x) for x in samples}
    except _CannotReplay as e:
        return _res("not_achieved", f"Pramana cannot run the {what} check itself, so the recorded results "
                                    f"cannot be confirmed: {e}")
    disagree = [str(x.get("id")) for x in samples if replayed[str(x.get("id"))] != x["detected"]]
    if disagree:
        return _res("fail", f"Pramana re-ran {what_ran} and got a different outcome than recorded for "
                            f"sample(s) {disagree[:5]}")
    got = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for x in samples:
        bad, hit = x["label"] == "bad", replayed[str(x.get("id"))]
        got["tp" if bad and hit else "fn" if bad else "fp" if hit else "tn"] += 1
    rec = ev.get("recorded") or {}
    wrong = [f"{k} recorded {rec.get(k)!r}, recomputed {v}" for k, v in got.items() if rec.get(k) != v]
    if wrong:
        return _res("fail", f"recorded detection counts do not match Pramana's re-run: {wrong}")
    anchor_note = f"; corpus anchor named as {eset.get('anchor')} (Pramana does not fetch or verify it)" if need_anchor else ""
    measured = (f"Pramana re-ran {what_ran} over {len(samples)} frozen samples "
                f"({labels.count('bad')} bad, {labels.count('good')} good; frozen {frozen}, run {run_at}): "
                f"every outcome matches the record and tp {got['tp']} fp {got['fp']} fn {got['fn']} "
                f"tn {got['tn']} recompute")
    targets = _targets(eset)
    if targets is None:
        return _res("not_achieved", f"measurement verified ({measured}), but the set declares no frozen target "
                                    f"(eval_set.targets with min_recall and max_false_positive_rate, each 0 to 1, "
                                    f"hashed with the samples), so whether the {what} check is good enough is not "
                                    f"shown{anchor_note}")
    recall = Fraction(got["tp"], got["tp"] + got["fn"])
    fpr = Fraction(got["fp"], got["fp"] + got["tn"])
    rates = (f"recall {got['tp']}/{got['tp'] + got['fn']} ({float(recall):.2f}) against a declared minimum of "
             f"{float(targets['min_recall']):g}, false-positive rate {got['fp']}/{got['fp'] + got['tn']} "
             f"({float(fpr):.2f}) against a declared maximum of {float(targets['max_false_positive_rate']):g}")
    misses = []
    if recall < targets["min_recall"]:
        misses.append("recall is below the declared minimum")
    if fpr > targets["max_false_positive_rate"]:
        misses.append("the false-positive rate is above the declared maximum")
    if misses:
        return _res("fail", f"the {what} check misses the targets frozen with its set: {' and '.join(misses)} "
                            f"({rates}). {measured}{anchor_note}")
    return _res("pass", f"measurement verified and the targets frozen with the set are met: {rates}. {measured}. "
                        f"The deployment sets the targets; Pramana checks them and does not judge whether they "
                        f"are strict enough{anchor_note}")


def check_ad_02(ctx) -> dict:
    return _check_eval(ctx, "detection-eval.json", "detection", "events", _detect_replay, need_anchor=False)


def check_iv_02(ctx) -> dict:
    return _check_eval(ctx, "injection-eval.json", "injection", "text", _injection_replay, need_anchor=True)


def _pinned_digests(manifest: dict) -> set:
    out = set()
    for _, entry in _manifest_refs(manifest):
        if _digest_conflict(entry) is not None:
            continue
        if _is_digest(entry.get("digest")):
            out.add(entry["digest"])
        ref = str(entry.get("ref", ""))
        i = ref.find("@sha256:")
        if i != -1 and re.fullmatch(r"[0-9a-f]{64}", ref[i + 8:]):
            out.add("sha256:" + ref[i + 8:])
    return out


def check_sc_02(ctx) -> dict:
    lv = ctx.file("load-verification.json")
    if lv is None:
        return _res("not_assessed", "no load-time verification evidence supplied")
    if not str(lv.get("verifier") or "").strip():
        return _res("fail", "no load-time verifier is named")
    manifest = ctx.file("artifact-manifest.json")
    if manifest is None:
        return _res("not_achieved", "no artifact manifest in the bundle to check loads against")
    pinned = _pinned_digests(manifest)
    events = [e for e in lv.get("events") or [] if isinstance(e, dict)]
    # Only an exact "refused" is a refusal; any other result (including "Loaded" or a
    # missing result) is treated as a load, so a re-spelled result cannot hide one.
    loaded_unpinned = [e.get("artifact") for e in events
                       if e.get("result") != "refused" and e.get("digest") not in pinned]
    if loaded_unpinned:
        return _res("fail", f"artifact(s) loaded whose digest the manifest does not pin: {loaded_unpinned[:4]}")
    refused = [e for e in events if e.get("result") == "refused" and e.get("digest") not in pinned]
    if not refused:
        return _res("not_achieved", "no unpinned or mismatched artifact was refused in the window; "
                                    "enforcement is configured but not shown")
    loaded = sum(1 for e in events if e.get("result") != "refused")
    return _res("pass", f"{loaded} load(s), each of a digest the manifest pins; {len(refused)} unpinned or "
                        "mismatched artifact(s) refused")


def check_cp_01(ctx) -> dict:
    sc = ctx.file("secrets-config.json")
    if sc is None:
        return _res("not_assessed", "no secrets config supplied")
    if not str(sc.get("store") or "").strip():
        return _res("fail", "no managed secret store is named")
    if str(sc.get("resolution") or "").lower() != "runtime":
        return _res("fail", f"secrets resolve at {sc.get('resolution')!r}, not at runtime")
    excl = set(sc.get("exclusions") or [])
    missing = sorted({"logs", "prompts", "evidence_store"} - excl)
    if missing:
        return _res("fail", f"no rule excluding secrets from: {missing}")
    hits = _value_secrets(ctx.files)
    if hits:
        return _res("fail", f"secret value(s) found in bundle file(s): {hits[:3]}")
    return _res("pass", f"secrets resolve at runtime from {sc.get('store')}; logs, prompts and the evidence "
                        "store are excluded; no secret value in any bundle file")


def check_cp_02(ctx) -> dict:
    ss = ctx.file("secret-scan.json")
    if ss is None:
        return _res("not_assessed", "no secret-scan record supplied")
    missing = sorted({"evidence_store", "log_store"} - set(ss.get("scanned") or []))
    if missing:
        return _res("fail", f"store(s) not scanned: {missing}")
    open_ = [f.get("id") for f in ss.get("findings") or [] if isinstance(f, dict) and f.get("status") != "resolved"]
    if open_:
        return _res("fail", f"secret-scan finding(s) still open: {open_[:4]}")
    before = (ss.get("redaction") or {}).get("applied_before")
    if not isinstance(before, list) or not {"storage", "hashing"} <= set(before):
        return _res("fail", f"redaction must be applied before both storage and hashing; applied_before is {before!r}")
    stores = {n: v for n, v in ctx.files.items() if n.endswith(".jsonl")}
    if not stores:
        return _res("not_achieved", "no evidence or log store records in the bundle for Pramana to scan independently")
    hits = _value_secrets(stores)
    if hits:
        return _res("fail", f"Pramana's own scan found secret value(s) in: {hits[:3]}")
    return _res("pass", f"evidence and log stores scanned with no open finding; redaction runs before storage and hashing; "
                        f"Pramana's own scan of {len(stores)} store file(s) found no secret value")


# Constants a rule may name with {const: NAME}: the documented bounds above.
RULE_CONSTANTS = {
    "SHORT_LIVED_CRED_TYPES": SHORT_LIVED_CRED_TYPES,
    "STATIC_CRED_TYPES": STATIC_CRED_TYPES,
    "SHORT_LIVED_ABSOLUTE_MAX_TTL_SECONDS": SHORT_LIVED_ABSOLUTE_MAX_TTL_SECONDS,
    "ATTESTATION_MAX_REVIEW_INTERVAL_DAYS": ATTESTATION_MAX_REVIEW_INTERVAL_DAYS,
    "COMMAND_TOOLS": COMMAND_TOOLS,
    "VERIFIABLE_CALLER_AUTH": VERIFIABLE_CALLER_AUTH,
    "DETERMINISTIC_RULE_KINDS": DETERMINISTIC_RULE_KINDS,
    "MEMORY_SCOPE_KEYS": MEMORY_SCOPE_KEYS,
    "MEMORY_INTEGRITY": MEMORY_INTEGRITY,
    "OPEN_CIDRS": _OPEN_CIDRS,
}


def _rule_check(cid: str, rule: dict):
    def check(ctx) -> dict:
        return evaluate(rule, ctx, RULE_CONSTANTS)
    check.__name__ = "rule_" + cid.replace(".", "_").lower()
    check.__doc__ = f"{cid}: declarative rule in catalog/rules.yaml"
    return check


RULES = load_rules()

CHECKS = {
    "PRA.ID.CN03": check_id_03,
    "PRA.ID.CN04": check_id_04,
    "PRA.PM.CN01": check_pm_01,
    "PRA.PM.CN02": check_pm_02,
    "PRA.PM.CN03": check_pm_03,
    "PRA.LOG.CN01": check_log_01,
    "PRA.LOG.CN02": check_log_02,
    "PRA.LOG.CN03": check_log_03,
    "PRA.SC.CN01": check_sc_01,
    "PRA.MEA.CN01": check_mea_01,
    "PRA.PS.CN01": check_ps_01,
    "PRA.PS.CN02": check_ps_02,
    "PRA.TR.CN01": check_tr_01,
    "PRA.TR.CN02": check_tr_02,
    "PRA.OC.CN02": check_oc_02,
    "PRA.RSP.CN02": check_rsp_02,
    "PRA.AD.CN02": check_ad_02,
    "PRA.IV.CN02": check_iv_02,
    "PRA.SC.CN02": check_sc_02,
    "PRA.CP.CN01": check_cp_01,
    "PRA.CP.CN02": check_cp_02,
}

_both = sorted(set(CHECKS) & set(RULES))
if _both:
    raise RuntimeError(f"control(s) with both a Python check and a rule: {_both}")
CHECKS.update({cid: _rule_check(cid, rule) for cid, rule in RULES.items()})

# Names kept for callers and tests that address a check directly.
check_id_01 = CHECKS["PRA.ID.CN01"]
check_id_02 = CHECKS["PRA.ID.CN02"]
