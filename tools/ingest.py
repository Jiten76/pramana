#!/usr/bin/env python3
"""Ingest a REAL yukti / Sakshi evidence ledger into a Pramana evidence bundle.

This is the bridge that makes Pramana a pramana *of* the real systems instead of
of hand-authored fixtures. It:

  1. reads an actual committed hash-chained ledger (yukti ChainFileEvidenceStore
     JSONL — yukti's attempts ledger, or a Sakshi live evidence pack),
  2. verifies it INDEPENDENTLY in yukti's own scheme (re-derived in
     tools/evidence_chain.py, never by importing yukti), including the out-of-band
     tip anchor, fail-closed, and
  3. stages the real bytes — copied VERBATIM, never re-hashed — as a Pramana
     evidence bundle under demo/live/, with a provenance.json recording where the
     bytes came from (source path, git commit, tip) and how they were verified.

The out-of-band anchor is a SIGNATURE over the tip, made with a key the pack holder
does not have (yukti docs/anchor-format.md, §1). A bare in-pack tip file is NOT an
anchor — a holder who re-stitches the ledger rewrites it too — so this tool never
treats one as out-of-band evidence. Supply a real anchor with one of:

  --anchor TIP_ANCHOR.json        a detached SSH signature over the tip
                                  (namespace yukti-evidence-tip), copied into the bundle
  --tag NAME --anchor-repo PATH   an SSH-signed git tag whose message records the tip
                                  (namespace git), exported into the bundle as
                                  GIT_TAG_ANCHOR.json so it verifies offline

Without one the bundle is staged honestly as `unanchored`. A `--tip` file is accepted
only as a weak self-consistency reference (a mismatch is a tamper signal); it never
earns assurance and is never labelled out-of-band.

If verification does not pass, it REFUSES to stage: no bundle is written, so a broken,
truncated, or anchor-failing ledger can never be laundered into a clean-looking fixture.

Usage:
  python3 tools/ingest.py --source <ledger.jsonl> --name <bundle> [--into demo/live] \\
      [--anchor <TIP_ANCHOR.json> | --tag <NAME> --anchor-repo <repo>] [--tip <tip.txt>]
  python3 tools/ingest.py --verify <ledger.jsonl> \\
      [--anchor <TIP_ANCHOR.json> | --tag <NAME> --anchor-repo <repo>] [--tip <tip.txt>]
      # verify only; stage nothing

No LLM, no network. Signature verification shells out to ssh-keygen (offline), the
spec's own verification command. The only thing trusted is the bytes on disk and the
pinned trust root.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is required: pip install pyyaml. This tool installs nothing on its own.")

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence_chain import (  # noqa: E402
    ChainVerification, is_yukti_chain, verify_chain,
)

ROOT = Path(__file__).resolve().parent.parent
_HEX64 = re.compile(r"\b([0-9a-f]{64})\b")


def _load_entries(path: Path) -> list:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _read_tip(tip_path: Path | None) -> str | None:
    if tip_path is None:
        return None
    return (tip_path.read_text(encoding="utf-8").strip() or None)


def _load_anchor(anchor_path: Path | None, tag: str | None, tag_repo: Path | None,
                 anchor_repo_url: str | None) -> dict | None:
    """Resolve the out-of-band anchor from the operator-supplied surface, or None.
    A TIP_ANCHOR.json is loaded verbatim; a git tag is exported to the portable
    GIT_TAG_ANCHOR.json shape (verbatim signed tag object) so it verifies offline.

    `tag_repo` is the LOCAL repo to read the signed tag from; `anchor_repo_url` is the
    PUBLIC location where the tag is (or will be) published, recorded as optional
    provenance. The public location is supplied explicitly and NEVER auto-derived from
    the local checkout's origin — origin may be a private backup remote whose name must
    not leak into a published bundle, and an unpublished anchor must not be dressed up
    as published."""
    if anchor_path is not None:
        return json.loads(anchor_path.read_text(encoding="utf-8"))
    if tag is not None:
        if tag_repo is None:
            sys.exit("--tag requires --anchor-repo <path to the repo holding the signed tag>")
        obj = subprocess.run(["git", "-C", str(tag_repo), "cat-file", "-p", tag],
                             capture_output=True, text=True, timeout=15)
        if obj.returncode != 0 or not obj.stdout:
            sys.exit(f"could not read signed git tag {tag!r} from {tag_repo}: {obj.stderr.strip()}")
        signed_object = obj.stdout
        m = _HEX64.search(signed_object.split("-----BEGIN SSH SIGNATURE-----", 1)[0])
        return {
            "namespace": "git",
            "surface": "git_tag",
            "tag": tag,
            "anchor_repo": anchor_repo_url,   # public location, explicit; null if not yet published
            "tip": m.group(1) if m else None,
            "signed_object": signed_object,
        }
    return None


def _anchor_filename(anchor: dict) -> str:
    return "GIT_TAG_ANCHOR.json" if "signed_object" in anchor else "TIP_ANCHOR.json"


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
        # Record the commit that last touched THIS file (the evidence's own commit),
        # not the repo HEAD — HEAD drifts as unrelated work lands, the file's commit
        # does not. Fall back to HEAD when the file's history is unavailable.
        commit = subprocess.run(["git", "-C", str(path.parent), "log", "-1", "--format=%H",
                                 "--", str(path)],
                                capture_output=True, text=True, timeout=10)
        if commit.returncode == 0 and commit.stdout.strip():
            info["git_commit"] = commit.stdout.strip()
        else:
            head = subprocess.run(["git", "-C", str(path.parent), "rev-parse", "HEAD"],
                                  capture_output=True, text=True, timeout=10)
            if head.returncode == 0 and head.stdout.strip():
                info["git_commit"] = head.stdout.strip()
    except Exception:
        pass
    return info


def verify(source: Path, anchor: dict | None, tip_path: Path | None) -> ChainVerification | None:
    entries = _load_entries(source)
    if not is_yukti_chain(entries):
        print(f"REFUSE: {source} is not a yukti/Sakshi hash-chained ledger (wrong line shape).")
        return None
    inpack_tip = _read_tip(tip_path)
    # A --tip that sits beside the source ledger is self-reported; say so plainly.
    if tip_path is not None and tip_path.resolve().parent == source.resolve().parent:
        print(f"note: {tip_path.name} sits in the source pack — treated as a self-consistency "
              f"reference only, never as an out-of-band anchor.")
    v = verify_chain(entries, anchor=anchor, inpack_tip=inpack_tip)
    print(f"source: {source}")
    print(f"  entries verified independently: {v.records}")
    print(f"  recomputed tip: {v.tip}")
    print(f"  out-of-band anchor: {v.anchor.state.upper()}"
          + (f" [{v.anchor.surface}, namespace {v.anchor.namespace}]" if v.anchor.surface else ""))
    print(f"    {v.anchor.detail}")
    if not v.ok:
        result = "FAILED"
    elif v.anchored:
        result = "VERIFIED (out-of-band anchored)"
    else:
        result = ("CHAIN INTACT, NOT out-of-band anchored — chain-integrity only, not an "
                  "attestation; barrier controls (LOG.CN02) will not pass")
    print(f"  result: {result}")
    for p in v.problems:
        print(f"    - {p}")
    return v


def stage(source: Path, name: str, anchor: dict | None, tip_path: Path | None, into: Path) -> None:
    v = verify(source, anchor, tip_path)
    if v is None or not v.ok:
        sys.exit("\nREFUSE to stage: verification did not pass. No bundle written.")

    out = ROOT / into / name
    out.mkdir(parents=True, exist_ok=True)

    # Copy the ledger bytes VERBATIM. Never parse-and-reserialize: the assessment
    # must verify the exact bytes yukti/Sakshi committed, not a round-trip of them.
    (out / "ledger.jsonl").write_bytes(source.read_bytes())
    if anchor is not None:
        (out / _anchor_filename(anchor)).write_text(
            json.dumps(anchor, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    inpack_tip = _read_tip(tip_path)
    if inpack_tip:
        (out / "published-tip.txt").write_text(inpack_tip + "\n", encoding="utf-8")

    src = _git_source(source)
    a = v.anchor
    provenance = {
        "bundle": name,
        "real": True,
        "synthetic": False,
        "source": {
            "repo": src["repo"],
            "path": src["path"],
            "git_commit": src["git_commit"],
        },
        "chain": {
            "scheme": "yukti.core.evidence.chain_file — re-derived independently in tools/evidence_chain.py (no yukti import)",
            "records": v.records,
            "recomputed_tip": v.tip,
        },
        "anchor": {
            "state": a.state,                 # verified | unanchored (failed never stages)
            "surface": a.surface,             # tip_anchor_json | git_tag | null
            "namespace": a.namespace,
            "signer": a.signer,
            "detail": a.detail,
        },
        "verified_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verifier": "pramana tools/ingest.py",
        "note": ("Chain linkage and per-record content-address were re-verified from the copied "
                 "bytes, and the tip was recomputed by chaining on recomputed entry hashes. Pramana "
                 "never re-hashed the payloads; a re-hash would verify Pramana's own arithmetic, not "
                 "yukti's committed ledger. The anchor state above is the fail-closed out-of-band "
                 "verdict: 'verified' means a signature by the pinned trust root signs this exact tip."),
    }
    (out / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")

    if a.state == "verified":
        anchor_summary = f", anchored out of band ({a.surface}, namespace {a.namespace})."
    else:
        anchor_summary = " (tip recorded in-pack only — not out-of-band anchored)."
    deployment = {
        "name": name,
        "real": True,
        "synthetic": False,
        "summary": (f"Real {v.records}-record evidence ledger ingested from {source.name} and "
                    f"independently re-verified in yukti's chain scheme" + anchor_summary),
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
    try:
        shown = out.relative_to(ROOT)
    except ValueError:
        shown = out  # --into pointed outside the repo; show the absolute path, don't crash
    print(f"\nstaged real evidence bundle -> {shown}/")
    for f in sorted(out.iterdir()):
        print(f"    {f.name}")


def main(argv: list) -> int:
    ap = argparse.ArgumentParser(description="Ingest a real yukti/Sakshi ledger into a Pramana bundle.")
    ap.add_argument("--source", type=Path, help="the committed ledger .jsonl to ingest")
    ap.add_argument("--verify", type=Path, dest="verify_only", help="verify a ledger and stage nothing")
    ap.add_argument("--name", help="bundle name under --into (required with --source)")
    ap.add_argument("--anchor", type=Path, help="a signed TIP_ANCHOR.json (namespace yukti-evidence-tip)")
    ap.add_argument("--tag", help="name of an SSH-signed git tag whose message records the tip")
    ap.add_argument("--anchor-repo", type=Path, dest="tag_repo", help="local repo holding --tag")
    ap.add_argument("--anchor-repo-url", dest="anchor_repo_url",
                    help="PUBLIC location where the tag is published (provenance only); omit if not "
                         "yet published publicly — never pass a private backup remote")
    ap.add_argument("--tip", type=Path, help="a bare tip file, used only as a self-consistency reference")
    ap.add_argument("--into", type=Path, default=Path("demo/live"), help="dir to stage under (default demo/live)")
    args = ap.parse_args(argv[1:])

    if args.verify_only:
        anchor = _load_anchor(args.anchor, args.tag, args.tag_repo, args.anchor_repo_url)
        v = verify(args.verify_only, anchor, args.tip)
        # Fail closed: a pure verify passes only when an out-of-band anchor verifies.
        # An unanchored-but-intact chain is chain-integrity only, not an attestation.
        return 0 if (v is not None and v.ok and v.anchored) else 1
    if args.source:
        if not args.name:
            ap.error("--name is required with --source")
        anchor = _load_anchor(args.anchor, args.tag, args.tag_repo, args.anchor_repo_url)
        stage(args.source, args.name, anchor, args.tip, args.into)
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
