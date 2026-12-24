"""Verify results/manifest.sha256 against the files in results/attacks."""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / "results" / "manifest.sha256"
ATTACKS_PREFIX = "results/attacks/"
HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def verify_manifest(manifest_path: Path = DEFAULT_MANIFEST) -> list[str]:
    manifest_path = manifest_path.resolve()
    root = manifest_path.parent.parent
    attacks_dir = root / "results" / "attacks"
    errors: list[str] = []
    if not manifest_path.is_file():
        return [f"manifest not found: {manifest_path}"]
    entries: dict[str, str] = {}
    for number, raw_line in enumerate(
        manifest_path.read_text(encoding="utf-8").splitlines(),
        start=1,
    ):
        if not raw_line:
            errors.append(f"line {number}: empty manifest line")
            continue
        if "  " not in raw_line:
            errors.append(f"line {number}: expected '<sha256>  <path>'")
            continue
        digest, relative_path = raw_line.split("  ", 1)
        if HASH_RE.fullmatch(digest) is None:
            errors.append(f"line {number}: invalid SHA-256 digest")
            continue
        if not relative_path.startswith(ATTACKS_PREFIX):
            errors.append(f"line {number}: path must start with {ATTACKS_PREFIX}")
            continue
        candidate = (root / relative_path).resolve()
        try:
            candidate.relative_to(attacks_dir.resolve())
        except ValueError:
            errors.append(f"line {number}: path escapes results/attacks")
            continue
        if relative_path in entries:
            errors.append(f"line {number}: duplicate path {relative_path}")
            continue
        if not candidate.is_file():
            errors.append(f"missing file: {relative_path}")
            continue
        actual = hashlib.sha256(candidate.read_bytes()).hexdigest()
        if actual != digest:
            errors.append(f"hash mismatch: {relative_path}")
        entries[relative_path] = digest

    actual_files = (
        {path.relative_to(root).as_posix() for path in attacks_dir.rglob("*") if path.is_file()}
        if attacks_dir.is_dir()
        else set()
    )
    for missing in sorted(actual_files - set(entries)):
        errors.append(f"unlisted file: {missing}")
    for extra in sorted(set(entries) - actual_files):
        errors.append(f"listed file absent from results/attacks: {extra}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    args = parser.parse_args(argv)
    errors = verify_manifest(args.manifest)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    count = len(
        [line for line in args.manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
    )
    print(f"OK: {count} files match {args.manifest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
