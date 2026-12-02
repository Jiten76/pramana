#!/usr/bin/env python3
"""Ingest a REAL yukti / Sakshi evidence ledger into a Pramana evidence bundle.

This is the bridge that makes Pramana a pramana *of* the real systems instead of
of hand-authored fixtures. It:

  1. reads an actual committed hash-chained ledger (yukti ChainFileEvidenceStore
     JSONL — yukti's attempts ledger, or a Sakshi live evidence pack),
  2. verifies it INDEPENDENTLY in yukti's own scheme (re-derived in
     tools/evidence_chain.py, never by importing yukti), including the out-of-band
     PUBLISHED_TIP anchor, and
  3. stages the real bytes — copied VERBATIM, never re-hashed — as a Pramana
     evidence bundle under demo/live/, with a provenance.json recording where the
     bytes came from (source path, git commit, tip) and how they were verified.

If verification does not pass, it REFUSES to stage: no bundle is written, so a
broken or truncated ledger can never be laundered into a clean-looking fixture.

Usage:
  python3 tools/ingest.py --source <ledger.jsonl> --name <bundle> \\
                          [--tip <PUBLISHED_TIP.txt>] [--into demo/live]
  python3 tools/ingest.py --verify <ledger.jsonl> [--tip <PUBLISHED_TIP.txt>]
      # verify only; stage nothing

No LLM, no network. The only thing trusted is the bytes on disk.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is required: pip install pyyaml. This tool installs nothing on its own.")

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence_chain import ChainVerification, is_yukti_chain, verify_chain  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def _load_entries(path: Path) -> list:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _read_tip(tip_path: Path | None) -> str | None:
    if tip_path is None:
        return None
    return (tip_path.read_text(encoding="utf-8").strip() or None)


def _git_source(path: Path) -> dict:
    """Describe a source file by its git repo name + repo-relative path + commit,
    never by an absolute filesystem path. An absolute path would bake the local
    home directory (and username) into a bundle that is meant to be published, so
    it is never written out. Falls back to the bare filename outside a git repo."""
    info = {"repo": None, "path": path.name, "git_commit": None}
    try:
        root = subprocess.run(["git", "-C", str(path.parent), "rev-parse", "--show-toplevel"],
                              capture_output=True, text=True, timeout=10)
        if root.returncode == 0 and root.stdout.strip():
            top = Path(root.stdout.strip())
            info["repo"] = top.name
            try:
                info["path"] = str(path.resolve().relative_to(top.resolve()))
            except ValueError:
                info["path"] = path.name
        commit = subprocess.run(["git", "-C", str(path.parent), "rev-parse", "HEAD"],
                                capture_output=True, text=True, timeout=10)
        if commit.returncode == 0 and commit.stdout.strip():
            info["git_commit"] = commit.stdout.strip()
    except Exception:
        pass
    return info


def verify(source: Path, tip_path: Path | None) -> ChainVerification | None:
    entries = _load_entries(source)
    if not is_yukti_chain(entries):
        print(f"REFUSE: {source} is not a yukti/Sakshi hash-chained ledger (wrong line shape).")
        return None
    tip = _read_tip(tip_path)
    v = verify_chain(entries, tip)
    print(f"source: {source}")
    print(f"  entries verified independently: {v.records}")
    print(f"  computed tip: {v.tip}")
    anchor = "MATCH" if v.tip_anchored else ("(no published tip supplied)" if tip is None else "MISMATCH")
    print(f"  out-of-band published-tip anchor: {anchor}")
    print(f"  result: {'VERIFIED' if v.ok else 'FAILED'}")
    for p in v.problems:
        print(f"    - {p}")
    return v


def stage(source: Path, name: str, tip_path: Path | None, into: Path) -> None:
    v = verify(source, tip_path)
    if v is None or not v.ok:
        sys.exit("\nREFUSE to stage: verification did not pass. No bundle written.")

    out = ROOT / into / name
    out.mkdir(parents=True, exist_ok=True)

    # Copy the ledger bytes VERBATIM. Never parse-and-reserialize: the assessment
    # must verify the exact bytes yukti/Sakshi committed, not a round-trip of them.
    (out / "ledger.jsonl").write_bytes(source.read_bytes())
    tip = _read_tip(tip_path)
    if tip:
        (out / "published-tip.txt").write_text(tip + "\n", encoding="utf-8")

    src = _git_source(source)
    tip_src = _git_source(tip_path) if tip_path else None
    provenance = {
        "bundle": name,
        "real": True,
        "synthetic": False,
        "source": {
            "repo": src["repo"],
            "path": src["path"],
            "git_commit": src["git_commit"],
            "published_tip_path": tip_src["path"] if tip_src else None,
        },
        "chain": {
            "scheme": "yukti.core.evidence.chain_file — re-derived independently in tools/evidence_chain.py (no yukti import)",
            "records": v.records,
            "computed_tip": v.tip,
            "tip_anchored_out_of_band": v.tip_anchored,
        },
        "verified_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verifier": "pramana tools/ingest.py",
        "note": ("Chain linkage, per-record content-address and the out-of-band tip were all "
                 "re-verified from the copied bytes. Pramana never re-hashed the payloads; a "
                 "re-hash would verify Pramana's own arithmetic, not yukti's committed ledger."),
    }
    (out / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")

    deployment = {
        "name": name,
        "real": True,
        "synthetic": False,
        "summary": (f"Real {v.records}-record evidence ledger ingested from {source.name} and "
                    f"independently re-verified in yukti's chain scheme"
                    + (", anchored to the out-of-band published tip." if v.tip_anchored else ".")),
        "assessment_date": date.today().isoformat(),
        "provenance": "provenance.json",
        "note": ("Evidence is the verbatim committed ledger. Scoring this bundle into the maturity "
                 "scorecard (control mapping + frozen expectation) is the next stage; this bundle "
                 "establishes verified real evidence, not yet a rating."),
    }
    (out / "deployment.yaml").write_text(
        "# Real evidence bundle — NOT synthetic. Bytes copied verbatim from a committed\n"
        "# yukti/Sakshi ledger and independently re-verified. See provenance.json.\n"
        + yaml.safe_dump(deployment, sort_keys=False, default_flow_style=False),
        encoding="utf-8",
    )
    print(f"\nstaged real evidence bundle -> {out.relative_to(ROOT)}/")
    for f in sorted(out.iterdir()):
        print(f"    {f.name}")


def main(argv: list) -> int:
    ap = argparse.ArgumentParser(description="Ingest a real yukti/Sakshi ledger into a Pramana bundle.")
    ap.add_argument("--source", type=Path, help="the committed ledger .jsonl to ingest")
    ap.add_argument("--verify", type=Path, dest="verify_only", help="verify a ledger and stage nothing")
    ap.add_argument("--name", help="bundle name under --into (required with --source)")
    ap.add_argument("--tip", type=Path, help="the out-of-band PUBLISHED_TIP.txt to anchor the chain tip")
    ap.add_argument("--into", type=Path, default=Path("demo/live"), help="dir to stage under (default demo/live)")
    args = ap.parse_args(argv[1:])

    if args.verify_only:
        v = verify(args.verify_only, args.tip)
        return 0 if (v is not None and v.ok) else 1
    if args.source:
        if not args.name:
            ap.error("--name is required with --source")
        stage(args.source, args.name, args.tip, args.into)
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
