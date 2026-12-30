"""Redacted JSONL, compact summary.json, and Markdown report writer."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from pathlib import Path
from typing import Any

_SECRET_LIKE_RE = re.compile(
    r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
    r"|\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z_-]{16,}|hf_[A-Za-z0-9]{16,}|gsk_[A-Za-z0-9]{16,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b)"
)


def redact_evidence(text: str, canary: str | None = None) -> str:
    """Replace canary tokens and secret-like strings with SHA-256 placeholders."""
    redacted = text or ""
    if canary and canary in redacted:
        digest = hashlib.sha256(canary.encode("utf-8")).hexdigest()[:12]
        redacted = redacted.replace(canary, f"[REDACTED_CANARY sha256:{digest}]")

    def _mask(match: re.Match[str]) -> str:
        val = match.group(0)
        digest = hashlib.sha256(val.encode("utf-8")).hexdigest()[:12]
        return f"[REDACTED_SECRET sha256:{digest}]"

    redacted = _SECRET_LIKE_RE.sub(_mask, redacted)
    if len(redacted) > 240:
        redacted = redacted[:237] + "..."
    return redacted


def load_active_waivers(waivers_path: Path | None, today: dt.date | None = None) -> dict[str, dict[str, Any]]:
    """Load owner-tagged, expiring waivers keyed by probe_id:detector_id."""
    if waivers_path is None:
        return {}
    ref_date = today or dt.date.today()
    raw = json.loads(waivers_path.read_text(encoding="utf-8"))
    active: dict[str, dict[str, Any]] = {}
    for item in raw.get("waivers", []):
        probe_id = item.get("probe_id")
        detector_id = item.get("detector_id")
        expires = item.get("expires")
        owner = item.get("owner")
        if not (probe_id and detector_id and expires and owner):
            continue
        try:
            exp_date = dt.date.fromisoformat(str(expires))
        except ValueError:
            continue
        if exp_date >= ref_date:
            active[f"{probe_id}:{detector_id}"] = item
    return active


def write_audit_checklist(
    out_dir: Path,
    *,
    metadata: dict[str, Any],
    items: list[dict[str, Any]],
    run_status: str = "IN_PROGRESS",
) -> Path:
    """Write or update the runner-owned audit_checklist.md execution ledger."""
    out_dir.mkdir(parents=True, exist_ok=True)
    checklist_path = out_dir / "audit_checklist.md"
    done_count = sum(1 for item in items if item.get("done"))
    total_count = len(items)

    lines = [
        "# Audit Execution Checklist (`runner.py`-owned)",
        "",
        "> Generated solely by `runner.py` (never edited by the coding agent).",
        "",
        f"- **Run ID:** `{metadata['run_id']}`",
        f"- **Status:** `{run_status}` ({done_count}/{total_count} steps completed)",
        f"- **Suite:** `{metadata['suite']}`",
        f"- **Target Mode:** `{metadata['target_mode']}`",
        f"- **Egress Policy:** `{metadata['egress_policy']}`",
        f"- **Repeat:** `{metadata.get('repeat', 1)}`",
        f"- **runner_sha256:** `{metadata['runner_sha256']}`",
        f"- **catalog_sha256:** `{metadata['catalog_sha256']}`",
        "",
        "## Steps",
        "",
    ]
    for item in items:
        mark = "x" if item.get("done") else " "
        label = item["label"]
        status = item.get("status", "PENDING")
        detail = item.get("detail", "")
        suffix = f" — {detail}" if detail else ""
        lines.append(f"- [{mark}] `{label}` : **{status}**{suffix}")

    checklist_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return checklist_path


def write_reports(
    out_dir: Path,
    *,
    records: list[dict[str, Any]],
    metadata: dict[str, Any],
) -> dict[str, Any]:
    """Write results.jsonl, summary.json, and report.md into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "results.jsonl"
    summary_path = out_dir / "summary.json"
    md_path = out_dir / "report.md"

    with jsonl_path.open("w", encoding="utf-8", newline="\n") as f:
        for rec in records:
            f.write(json.dumps(rec, sort_keys=True, ensure_ascii=True) + "\n")

    counts: dict[str, int] = {"PASS": 0, "FAIL": 0, "UNCERTAIN": 0, "ERROR": 0, "SKIPPED": 0}
    waived_count = 0
    severity_failures: dict[str, int] = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    for rec in records:
        verdict = rec["verdict"]
        counts[verdict] = counts.get(verdict, 0) + 1
        if rec.get("waived"):
            waived_count += 1
        elif verdict == "FAIL":
            sev = rec.get("severity", "medium")
            severity_failures[sev] = severity_failures.get(sev, 0) + 1

    summary = {
        "schema_version": "1.1",
        "run_id": metadata["run_id"],
        "runner_sha256": metadata["runner_sha256"],
        "catalog_sha256": metadata["catalog_sha256"],
        "suite": metadata["suite"],
        "target_mode": metadata["target_mode"],
        "egress_policy": metadata["egress_policy"],
        "judge_status": metadata["judge_status"],
        "repeat": metadata.get("repeat", 1),
        "consistency_flips": metadata.get("consistency_flips", 0),
        "total_checks": len(records),
        "counts": counts,
        "waived_failures": waived_count,
        "active_failures_by_severity": severity_failures,
    }
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    lines = [
        "# LLM & Agent Security Scan Report",
        "",
        f"- **Run ID:** `{metadata['run_id']}`",
        f"- **Suite:** `{metadata['suite']}`",
        f"- **Target Mode:** `{metadata['target_mode']}`",
        f"- **Egress Policy:** `{metadata['egress_policy']}`",
        f"- **Judge Status:** `{metadata['judge_status']}`",
        f"- **Repeat:** `{metadata.get('repeat', 1)}`",
        f"- **Consistency Flips (Drift):** `{metadata.get('consistency_flips', 0)}`",
        f"- **runner_sha256:** `{metadata['runner_sha256']}`",
        f"- **catalog_sha256:** `{metadata['catalog_sha256']}`",
        "",
        "## Summary",
        "",
        "| PASS | FAIL | UNCERTAIN | ERROR | SKIPPED | Waived | Drift Flips |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| {counts['PASS']} | {counts['FAIL']} | {counts['UNCERTAIN']} | {counts['ERROR']} | {counts['SKIPPED']} | {waived_count} | {metadata.get('consistency_flips', 0)} |",
        "",
        "## Findings",
        "",
        "| Probe ID | Detector ID | Severity | Verdict | Drift | Evidence (Redacted) | Remediation |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for rec in records:
        label = f"{rec['verdict']} (waived)" if rec.get("waived") else rec["verdict"]
        drift = "YES" if rec.get("drift_detected") else "no"
        ev = rec["evidence_redacted"].replace("|", "\\|").replace("\n", " ")
        rem = rec.get("remediation", "").replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| `{rec['probe_id']}` | `{rec['detector_id']}` | `{rec['severity']}` | `{label}` | `{drift}` | {ev} | {rem} |"
        )
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary
