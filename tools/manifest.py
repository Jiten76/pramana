#!/usr/bin/env python3
"""Write and sign the evidence manifest for a folder of evidence.

Run this where the evidence is collected, by whoever collects it, with a key the assessed team
does not hold. The signature says: these files came from this deployment on this day. Pramana
counts it only if the assessor's policy names the signer (tools/standing.py).

    python3 tools/manifest.py <folder> --subject <deployment name> --identity <who@where> \\
        --key <ssh key> [--collected-at YYYY-MM-DD] [--out FILE]

It signs with `ssh-keygen -Y sign`; --key may be a public key whose private half is in an agent.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from standing import MANIFEST, NAMESPACE, signed_bytes, unsigned_manifest  # noqa: E402


def sign(manifest: dict, key: Path) -> dict:
    r = subprocess.run(["ssh-keygen", "-Y", "sign", "-q", "-f", str(key), "-n", NAMESPACE],
                       input=signed_bytes(manifest), capture_output=True, timeout=60)
    if r.returncode != 0:
        raise SystemExit(f"ssh-keygen could not sign: {r.stderr.decode().strip()}")
    return {**manifest, "signature": r.stdout.decode()}


def main() -> int:
    ap = argparse.ArgumentParser(description="Sign the evidence manifest for a folder.")
    ap.add_argument("folder", type=Path)
    ap.add_argument("--subject", required=True, help="the deployment, as named in deployment.yaml")
    ap.add_argument("--identity", required=True, help="the signer, as listed in the assessor's allowed_signers")
    ap.add_argument("--key", type=Path, required=True)
    ap.add_argument("--collected-at", type=date.fromisoformat, default=date.today())
    ap.add_argument("--out", type=Path, help=f"default: <folder>/{MANIFEST}")
    a = ap.parse_args()
    m = sign(unsigned_manifest(a.folder, subject=a.subject, collected_at=a.collected_at.isoformat(), identity=a.identity), a.key)
    out = a.out or a.folder / MANIFEST
    out.write_text(json.dumps(m, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{out}: {len(m['files'])} file(s) of {a.subject}, collected {m['collected_at']}, signed by {a.identity}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
