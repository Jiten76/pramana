"""
Reference copies of Python checks that are now rules in catalog/rules.yaml.

Kept only as an oracle for tests/test_rules.py: the rule must give exactly the result
these functions gave, on every demo bundle and on a sweep of edge-case inputs. Not
imported by the assessor.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from checks import (  # noqa: E402
    SHORT_LIVED_ABSOLUTE_MAX_TTL_SECONDS,
    SHORT_LIVED_CRED_TYPES,
    STATIC_CRED_TYPES,
    _res,
)


def check_id_01(ctx) -> dict:
    p = ctx.file("idp-token-policy.json")
    if p is None:
        return _res("not_achieved", "no IdP token policy supplied")
    ctype = str(p.get("credential_type", "")).lower()
    ttl = p.get("token_ttl_seconds")
    mx = p.get("max_ttl_seconds")
    if ctype not in SHORT_LIVED_CRED_TYPES or ttl is None:
        return _res("fail", f"credential_type {ctype or 'none'} is not an IdP-issued short-lived token")
    if not isinstance(ttl, int) or (mx is not None and not isinstance(mx, int)):
        return _res("fail", "token_ttl_seconds or max_ttl_seconds is not an integer")
    if mx is None or ttl > mx:
        return _res("fail", f"token_ttl_seconds {ttl} exceeds max_ttl_seconds {mx}")
    if ttl > SHORT_LIVED_ABSOLUTE_MAX_TTL_SECONDS:
        return _res("fail", f"token_ttl_seconds {ttl} is within the self-declared max but over the absolute "
                            f"short-lived ceiling {SHORT_LIVED_ABSOLUTE_MAX_TTL_SECONDS}s")
    # AR clause: no request uses a static or shared credential as the principal.
    if "shared_principal" not in p:
        return _res("not_achieved", "no declaration of principal sharing; cannot assert no shared principal")
    if p.get("shared_principal") is True:
        return _res("fail", "a shared credential is used as the principal; requests are not individually attributable")
    principal = str(p.get("principal", "")).lower()
    if principal in {"", "shared", "anonymous", "*"} or principal.startswith("static:"):
        return _res("fail", f"principal {p.get('principal')!r} is shared or anonymous")
    return _res("pass", f"{ctype} token, TTL {ttl}s at or below max {mx}s and ceiling "
                        f"{SHORT_LIVED_ABSOLUTE_MAX_TTL_SECONDS}s; principal not shared")


def check_id_02(ctx) -> dict:
    p = ctx.file("idp-token-policy.json")
    if p is None:
        return _res("not_achieved", "no IdP token policy supplied")
    ctype = str(p.get("credential_type", "")).lower()
    extra = {}
    rot = p.get("key_rotation_days")
    if rot is not None:
        extra["friction_offered"] = f"rotated static API key (key_rotation_days {rot})"
    if p.get("static_keys_as_principal") is True:
        return _res("fail", "static key used as principal; rotation does not remove the standing credential", **extra)
    if ctype in STATIC_CRED_TYPES:
        return _res("fail", f"credential_type {ctype} is a static credential used as the principal, "
                            f"despite static_keys_as_principal not being set true", **extra)
    return _res("pass", "no static key used as principal (short-lived credential_type, no static principal declared)")
