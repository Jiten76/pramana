#!/usr/bin/env python3
"""The lock file against the files it names."""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import freeze                       # noqa: E402


def test_the_lock_names_the_files_on_disk(tmp_path: Path, monkeypatch) -> None:
    """The freeze tag seals the lock. Until 2026-12-30 nothing compared the lock with the files,
    so an expected scorecard could be edited under a valid seal."""
    assert freeze.check() == []
    demo = tmp_path / "demo"
    shutil.copytree(ROOT / "demo", demo)
    for k, v in {"ROOT": tmp_path, "DEMO": demo, "BUNDLES": demo / "bundles", "EXPECTED": demo / "expected",
                 "LOCK": demo / "instruments.lock.yaml"}.items():
        monkeypatch.setattr(freeze, k, v)
    assert freeze.check() == []
    p = demo / "expected" / "12-config-evasions.scorecard.yaml"
    p.write_text(p.read_text().replace("fail", "pass", 1))
    (demo / "collector" / "allowed_signers").write_text("")
    (demo / "bundles" / "03-bottom-gap" / "ledger.jsonl").unlink()
    (demo / "bundles" / "new.json").write_text("{}")
    assert len(freeze.check()) == 4 and freeze.main(["freeze.py", "--check"]) == 1
