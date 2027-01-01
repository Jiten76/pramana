#!/usr/bin/env python3
"""Who vouches for the evidence, for which deployment, and as of when.

A check reads a file and says whether its content meets the control. That is not yet a
reason to believe the file. Anyone can write `{"default_action": "deny"}`. This module
answers the other half, from inputs the assessed team does not control:

  the evidence manifest   EVIDENCE_MANIFEST.json, beside the evidence or sent separately. It
                          lists the SHA-256 of every file, names the deployment and the day of
                          collection, and is signed (SSH signature, namespace
                          pramana-evidence) by whoever collected the evidence.
  the assessor's policy   catalog/assessor-policy.yaml, or the file given with --policy. It
                          names whose signatures count, the assessment date, how old evidence
                          may be, the retention floor, and which evaluation sets the assessor
                          accepts. It is never read from the bundle.

A pass whose files nobody trusted has signed is reported as `declared`: what the deployment
wrote meets the rule, and that is all that is known. `declared` never counts toward a tier.

What this does not do: it cannot tell whether the signer told the truth. It says who to ask.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - assess.py reports the missing dependency
    yaml = None

from evidence_chain import TRUST_ROOT_ALLOWED_SIGNERS, _ssh_verify, strict_loads

MANIFEST = "EVIDENCE_MANIFEST.json"
FORMAT = "pramana-evidence-manifest/1"
NAMESPACE = "pramana-evidence"
DEFAULT_POLICY = Path(__file__).resolve().parent.parent / "catalog" / "assessor-policy.yaml"

#: Files that carry their own proof, or are not evidence.
SELF_PROVING = {"TIP_ANCHOR.json", "GIT_TAG_ANCHOR.json", "published-tip.txt", MANIFEST}


class PolicyError(ValueError):
    """The assessor's policy cannot be used. Never turned into a result."""


def _day(v) -> date:
    return v if isinstance(v, date) and not isinstance(v, datetime) else date.fromisoformat(str(v)[:10])


@dataclass
class Policy:
    """What the assessor decides. Nothing here may come from the assessed bundle."""
    name: str = "built-in"
    as_of: object = None                        # assessment date; today when not given
    signers: str = ""                           # allowed_signers text; the pinned key when empty
    max_evidence_age_days: int = 90
    min_retention_days: int = 184
    accepted_eval_sets: list = field(default_factory=list)
    ledger_tips: dict = field(default_factory=dict)     # tip -> {subject, received}
    subjects: dict = field(default_factory=dict)        # name -> {as_of}: used by the demo
    manifests: Path | None = None               # manifests delivered apart from the bundles
    digest: str | None = None

    def date_for(self, subject: str) -> date:
        return _day((self.subjects.get(subject) or {}).get("as_of") or self.as_of or date.today())

    def signer_text(self) -> str:
        return self.signers or TRUST_ROOT_ALLOWED_SIGNERS


_POLICY_KEYS = {"name", "as_of", "signers_file", "max_evidence_age_days", "min_retention_days",
                "accepted_eval_sets", "ledger_tips", "subjects", "manifests"}


def load_policy(path: Path = DEFAULT_POLICY, as_of=None) -> Policy:
    raw = path.read_bytes()
    d = yaml.safe_load(raw) or {}
    if set(d) - _POLICY_KEYS:
        raise PolicyError(f"{path.name}: unknown key(s) {sorted(set(d) - _POLICY_KEYS)}")
    p = Policy(name=str(d.get("name") or path.stem), digest=hashlib.sha256(raw).hexdigest())
    for k in ("max_evidence_age_days", "min_retention_days"):
        if k in d:
            if not isinstance(d[k], int) or isinstance(d[k], bool) or d[k] < 1:
                raise PolicyError(f"{path.name}: {k} must be a whole number of days, at least 1")
            setattr(p, k, d[k])
    p.as_of = as_of or d.get("as_of")
    p.accepted_eval_sets = list(d.get("accepted_eval_sets") or [])
    p.ledger_tips = dict(d.get("ledger_tips") or {})
    p.subjects = {} if as_of else dict(d.get("subjects") or {})
    if d.get("signers_file"):
        p.signers = (path.parent / d["signers_file"]).read_text(encoding="utf-8")
    if d.get("manifests"):
        p.manifests = path.parent / d["manifests"]
    return p


# ---- the manifest ----------------------------------------------------------

def file_digest(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def unsigned_manifest(bundle: Path, *, subject: str, collected_at: str, identity: str) -> dict:
    """The manifest for every evidence file in a folder, ready for its signature."""
    names = sorted(p.name for p in bundle.iterdir() if p.is_file() and p.name not in SELF_PROVING)
    return {"format": FORMAT, "subject": subject, "collected_at": collected_at, "identity": identity,
            "files": {n: file_digest(bundle / n) for n in names}}


def signed_bytes(manifest: dict) -> bytes:
    """The exact bytes the signature covers: the manifest without its signature."""
    return json.dumps({k: v for k, v in manifest.items() if k != "signature"}, sort_keys=True,
                      separators=(",", ":"), ensure_ascii=True).encode()


@dataclass
class Standing:
    """What the manifest establishes for one bundle, on one date."""
    vouched: bool
    detail: str
    subject: str | None = None
    signer: str | None = None
    collected_at: str | None = None
    listed: dict = field(default_factory=dict)
    digests: dict = field(default_factory=dict)

    def problem(self, name: str) -> tuple[str, str] | None:
        """Why this file does not count, as (status, reason), or None when it does."""
        if not self.vouched:
            return "declared", self.detail
        want = self.listed.get(name)
        if want is None:
            return "declared", f"{name} is not in the signed evidence manifest"
        if want != self.digests.get(name):
            return "fail", f"{name} is not the file that was signed: it was changed after collection"
        return None


def establish(name: str, ctx, policy: Policy) -> Standing:
    digests = getattr(ctx, "digests", None) or {}
    m = ctx.files.get(MANIFEST)
    if m is None and policy.manifests is not None and (policy.manifests / f"{name}.json").is_file():
        m = strict_loads((policy.manifests / f"{name}.json").read_text(encoding="utf-8"))
    today = policy.date_for(name)

    def no(why, **kw):
        return Standing(False, why, digests=digests, **kw)

    if not isinstance(m, dict):
        return no("no signed evidence manifest: nobody outside the deployment vouches for this file")
    if m.get("format") != FORMAT or not isinstance(m.get("files"), dict) or not isinstance(m.get("identity"), str) \
            or not isinstance(m.get("signature"), str) or not isinstance(m.get("subject"), str):
        return no("the evidence manifest is not in the expected format")
    who = {"subject": m["subject"], "signer": m["identity"], "collected_at": str(m.get("collected_at"))}
    if not _ssh_verify(signed_bytes(m), m["signature"], namespace=NAMESPACE, identity=m["identity"],
                       allowed_signers=policy.signer_text()):
        return no(f"the evidence manifest is not signed by anyone the assessor trusts (claims {m['identity']})", **who)
    if m["subject"] != name:
        return no(f"the signed evidence is about {m['subject']!r}, not {name!r}", **who)
    try:
        age = (today - _day(m.get("collected_at"))).days
    except ValueError:
        return no("the evidence manifest has no collection date", **who)
    if age < 0:
        return no(f"the evidence is dated {m['collected_at']}, after the assessment on {today}", **who)
    if age > policy.max_evidence_age_days:
        return no(f"the evidence was collected {age} days before the assessment; the assessor accepts "
                  f"{policy.max_evidence_age_days}", **who)
    return Standing(True, f"signed by {m['identity']} on {m['collected_at']}", listed=m["files"], digests=digests, **who)


# ---- a run ledger: whose, and when ------------------------------------------

def ledger_dates(entries: list) -> tuple[date, date] | None:
    """The first and last wall-clock day a ledger speaks of, or None when it has only a step
    counter. `judged_at` is written by the engine; a number is a time of day only from 2001 on."""
    days = []

    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                if k == "judged_at" and isinstance(v, str):
                    try:
                        days.append(_day(v))
                    except ValueError:
                        pass
                elif k in ("ts", "timestamp") and isinstance(v, (int, float)) and not isinstance(v, bool) and 1e9 < v < 1e11:
                    days.append(datetime.fromtimestamp(v, timezone.utc).date())
                else:
                    walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
    for e in entries:
        walk(e.get("record") if isinstance(e, dict) else None)
    return (min(days), max(days)) if days else None


def ledger_problem(name: str, entries: list, verification, st: Standing, policy: Policy) -> tuple[str, str] | None:
    """Why this ledger does not count for this deployment today, or None when it does.

    The tip signature proves the bytes. It names no deployment and no day, so a genuine pack
    of somebody else's run, or of a run last year, carries a perfectly good one. Whose run it
    is comes from the signed manifest or from the assessor's own list of tips."""
    today = policy.date_for(name)
    bound = policy.ledger_tips.get(verification.tip)
    if isinstance(bound, dict) and verification.anchored:
        if bound.get("subject") != name:
            return "declared", f"the assessor holds this run's tip as {bound.get('subject')!r}, not {name!r}"
    else:
        p = st.problem("ledger.jsonl")
        if p is not None:
            if p[0] == "fail":
                return p
            why = "its tip is signed, but the signature names no deployment" if verification.anchored else "its tip is not signed"
            return "declared", f"nothing shows that this run belongs to {name!r}: {why}; {p[1]}"
    days = ledger_dates(entries)
    if days is None:
        return "declared", "the run ledger holds no time of day, so it cannot be told from an old run"
    if days[1] > today + timedelta(days=1):
        return "fail", f"the run ledger speaks of {days[1]}, after the assessment on {today}"
    if (today - days[0]).days > policy.max_evidence_age_days:
        return "declared", (f"the run ledger goes back to {days[0]}, {(today - days[0]).days} days before the assessment; "
                            f"the assessor accepts {policy.max_evidence_age_days}")
    return None


# ---- fields nobody reads -----------------------------------------------------

FIELDS_FILE = Path(__file__).resolve().parent.parent / "catalog" / "evidence-fields.yaml"
_FIELDS: dict | None = None


def _known_fields() -> dict:
    global _FIELDS
    if _FIELDS is None:
        _FIELDS = yaml.safe_load(FIELDS_FILE.read_text(encoding="utf-8"))
    return _FIELDS


def unread_fields(name: str, doc) -> list:
    """Fields in an evidence file that no check reads. One of them may say that the setting
    the check did read is switched off, so a file with any cannot earn a pass."""
    known = _known_fields()
    if name not in known["files"]:
        return []
    allowed, free = set(known["files"][name]), set(known["anywhere"])
    out = []

    def walk(x, path):
        if isinstance(x, dict):
            for k, v in x.items():
                p = f"{path}.{k}" if path else str(k)
                if k in free:
                    continue
                if p + ".*" in allowed:
                    continue
                if p in allowed or any(a.startswith((p + ".", p + "[]")) for a in allowed):
                    walk(v, p)
                else:
                    out.append(p)
        elif isinstance(x, list):
            for v in x:
                walk(v, path + "[]")
    walk(doc, "")
    return sorted(set(out))
