from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def read_jsonl_log(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        records.append(json.loads(line))
    return records


def collect_backchannel_events(evidence_dir: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    interesting_events = {
        "discovery_served",
        "discovery_cached",
        "jwks_served",
        "jwks_cached",
        "token_issued",
        "token_pkce_failed",
        "token_redirect_uri_mismatch",
        "token_code_replay_rejected",
        "authorize_rejected_redirect_uri",
        "authorize_rejected_response_type",
        "userinfo_served",
        "userinfo_rejected",
        "token_revoked",
        "backchannel_logout_sent",
        "backchannel_logout_applied",
        "callback_rejected_state",
        "callback_rejected_id_token",
        "callback_session_created",
    }
    for fname in ("op_server.log", "rp1_server.log", "rp2_server.log"):
        fpath = evidence_dir / fname
        for rec in read_jsonl_log(fpath):
            if rec.get("event") in interesting_events:
                events.append({
                    "source": fname.replace(".log", ""),
                    "ts": rec.get("ts"),
                    "event": rec.get("event"),
                    "method": rec.get("method"),
                    "path": rec.get("path"),
                    "status_code": rec.get("status"),
                    "client_id": rec.get("client_id"),
                    "error": rec.get("error"),
                    "details": rec.get("details"),
                })
    return events


def collect_log_stats(evidence_dir: Path) -> list[dict[str, Any]]:
    stats: list[dict[str, Any]] = []
    for fname in ("op_server.log", "rp1_server.log", "rp2_server.log"):
        fpath = evidence_dir / fname
        if fpath.exists():
            text = fpath.read_text(encoding="utf-8", errors="replace")
            lines = [ln for ln in text.splitlines() if ln.strip()]
            stats.append({
                "filename": fname,
                "size_bytes": fpath.stat().st_size,
                "line_count": len(lines),
            })
    return stats


def assert_no_secrets_leaked(evidence_dir: Path, forbidden_literals: list[str]) -> dict[str, Any]:
    checked_files: list[str] = []
    leaks: list[dict[str, str]] = []
    for path in sorted(evidence_dir.glob("*")):
        if not path.is_file():
            continue
        if path.suffix.lower() not in (".log", ".json"):
            continue
        checked_files.append(path.name)
        text = path.read_text(encoding="utf-8", errors="replace")
        for secret in forbidden_literals:
            if secret and secret in text:
                leaks.append({"file": path.name, "secret_prefix": secret[:4] + "***"})
    if leaks:
        raise AssertionError(f"Secret leakage detected in evidence files: {leaks}")
    return {"checked_files": checked_files, "leaks_found": 0}
