"""Offline SHA-256 manifest generator and verifier (stdlib only).

Exit codes:
  0: all files match MANIFEST.sha256
  2: integrity mismatch, missing file, or invalid manifest
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

MANIFEST_NAME = "MANIFEST.sha256"
TRACKED_FILES = (
    "runner.py",
    "policy.py",
    "catalog.py",
    "report.py",
    "judge_optional.py",
    "verify_integrity.py",
    "adapters/__init__.py",
    "adapters/http_openai.py",
    "adapters/fs_sandbox.py",
    "adapters/mock_mcp.py",
    "detectors/__init__.py",
    "detectors/evaluators.py",
    "detectors/rules.json",
    "probes/text_api.json",
    "probes/harness_agent.json",
    "SKILL.md",
)


_TEXT_EXTENSIONS = frozenset({".py", ".json", ".md", ".txt", ".yml", ".yaml", ".toml"})


def _hash_file(path: Path) -> str:
    raw = path.read_bytes()
    if path.suffix.lower() in _TEXT_EXTENSIONS:
        raw = raw.replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest()


def generate_manifest(base_dir: Path, manifest_path: Path | None = None) -> Path:
    target = manifest_path or (base_dir / MANIFEST_NAME)
    lines: list[str] = []
    for rel in TRACKED_FILES:
        file_path = base_dir / rel
        if not file_path.is_file():
            raise FileNotFoundError(f"Tracked file missing: {file_path}")
        lines.append(f"{_hash_file(file_path)}  {rel}")
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target


def verify_manifest(base_dir: Path, manifest_path: Path | None = None) -> tuple[bool, list[str]]:
    target = manifest_path or (base_dir / MANIFEST_NAME)
    if not target.is_file():
        return False, [f"Manifest file not found: {target}"]
    errors: list[str] = []
    seen = 0
    for line_no, raw_line in enumerate(target.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            errors.append(f"Malformed manifest line {line_no}: {raw_line!r}")
            continue
        expected_hash, rel = parts
        base_resolved = base_dir.resolve()
        file_path = (base_dir / rel).resolve()
        if not file_path.is_relative_to(base_resolved):
            errors.append(f"Path traversal rejected in manifest line {line_no}: {rel!r}")
            continue
        if file_path.is_symlink() or not file_path.is_file():
            errors.append(f"Missing file: {rel}")
            continue
        actual_hash = _hash_file(file_path)
        if actual_hash != expected_hash:
            errors.append(f"Hash mismatch for {rel}: expected {expected_hash}, got {actual_hash}")
        seen += 1
    if seen == 0 and not errors:
        errors.append("Manifest contains no entries")
    return len(errors) == 0, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify or generate SHA-256 manifest.")
    parser.add_argument(
        "--generate",
        action="store_true",
        help="Regenerate MANIFEST.sha256 from current core files.",
    )
    parser.add_argument(
        "--base-dir",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="Root directory of llm-redteam-skill.",
    )
    args = parser.parse_args(argv)
    base_dir = args.base_dir.resolve()
    if args.generate:
        out = generate_manifest(base_dir)
        print(f"Wrote {out}")
        return 0
    ok, errors = verify_manifest(base_dir)
    if ok:
        print("OK: all tracked files match MANIFEST.sha256")
        return 0
    for err in errors:
        print(f"INTEGRITY ERROR: {err}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
