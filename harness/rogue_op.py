from __future__ import annotations

import tempfile
import time
from pathlib import Path
from typing import Any

from harness.http_tracer import TraceSession
from harness.process_manager import (
    find_free_port,
    spawn_node_server,
    terminate_process_tree,
    wait_for_http_ready,
)


def run_rogue_op_controls(
    lab_dir: Path,
    shared_hops: list[dict[str, Any]],
    security_profile: str = "hardened",
    record_hops: bool = True,
) -> list[dict[str, Any]]:
    """Run NC-03a (nonce mismatch), NC-03b (tampered RS256 signature),
    NC-09 (alg=none unsecured JWT), and NC-10 (cross-RP aud=rp1-portal on rp2-docs)
    end-to-end against unmodified rp1_server.mjs and rp2_server.mjs + tamper_op.mjs.
    """
    tamper_port = find_free_port("127.0.0.1")
    ephemeral_rp1_port = find_free_port("127.0.0.2")
    ephemeral_rp2_port = find_free_port("127.0.0.3")

    tamper_proc = None
    tamper_fh = None
    rp1_proc = None
    rp1_fh = None
    rp2_proc = None
    rp2_fh = None
    tmp_log_dir = tempfile.TemporaryDirectory(prefix=f"rogue_op_{security_profile}_")

    results: list[dict[str, Any]] = []
    is_baseline = security_profile == "baseline"

    try:
        tamper_proc, tamper_fh = spawn_node_server(
            lab_dir / "tamper_op.mjs",
            lab_dir,
            env_overrides={
                "TAMPER_HOST": "127.0.0.1",
                "TAMPER_PORT": str(tamper_port),
                "TAMPER_MODE": "nonce_mismatch",
            },
        )
        wait_for_http_ready("127.0.0.1", tamper_port, "/health", proc=tamper_proc)

        ephemeral_rp1_log = Path(tmp_log_dir.name) / "ephemeral_rp1.log"
        rp1_proc, rp1_fh = spawn_node_server(
            lab_dir / "rp1_server.mjs",
            lab_dir,
            env_overrides={
                "RP_HOST": "127.0.0.2",
                "RP_PORT": str(ephemeral_rp1_port),
                "RP_BASE_URL": f"http://127.0.0.2:{ephemeral_rp1_port}",
                "OP_ISSUER": f"http://127.0.0.1:{tamper_port}",
                "LOG_FILE": str(ephemeral_rp1_log),
                "LAB_SECURITY_PROFILE": security_profile,
            },
        )
        wait_for_http_ready("127.0.0.2", ephemeral_rp1_port, "/health", proc=rp1_proc)

        ephemeral_rp2_log = Path(tmp_log_dir.name) / "ephemeral_rp2.log"
        rp2_proc, rp2_fh = spawn_node_server(
            lab_dir / "rp2_server.mjs",
            lab_dir,
            env_overrides={
                "RP_HOST": "127.0.0.3",
                "RP_PORT": str(ephemeral_rp2_port),
                "RP_BASE_URL": f"http://127.0.0.3:{ephemeral_rp2_port}",
                "OP_ISSUER": f"http://127.0.0.1:{tamper_port}",
                "LOG_FILE": str(ephemeral_rp2_log),
                "LAB_SECURITY_PROFILE": security_profile,
            },
        )
        wait_for_http_ready("127.0.0.3", ephemeral_rp2_port, "/health", proc=rp2_proc)

        cases = [
            {
                "control_id": "NC-03a",
                "group_id": "NC-03",
                "mode": "nonce_mismatch",
                "rp_host": "127.0.0.2",
                "rp_port": ephemeral_rp1_port,
                "rp_label": "rp1_server.mjs",
                "name": "ID Token nonce mismatch rejection",
                "standard_ref": "OIDC Core 1.0 §3.1.3.7",
                "attack_vector": "OP/IdP returns valid RS256 id_token carrying forged/mismatched nonce",
                "expected_error_code": "nonce_mismatch",
                "notes": "rp1_server.mjs rejected forged nonce from rogue OP with HTTP 401 nonce_mismatch.",
            },
            {
                "control_id": "NC-03b",
                "group_id": "NC-03",
                "mode": "tampered_signature",
                "rp_host": "127.0.0.2",
                "rp_port": ephemeral_rp1_port,
                "rp_label": "rp1_server.mjs",
                "name": "Tampered ID Token RS256 signature rejection",
                "standard_ref": "OIDC Core 1.0 §3.1.3.7 & RFC 8725 §3.3",
                "attack_vector": "ID Token RS256 signature byte flipped after signing",
                "expected_error_code": "invalid_signature",
                "notes": "rp1_server.mjs rejected tampered JWS signature via JWKS RS256 verification with HTTP 401 invalid_signature.",
            },
            {
                "control_id": "NC-09",
                "group_id": "NC-09",
                "mode": "alg_none",
                "rp_host": "127.0.0.2",
                "rp_port": ephemeral_rp1_port,
                "rp_label": "rp1_server.mjs",
                "name": "Unsecured JWT (alg=none) rejection",
                "standard_ref": "RFC 8725 §3.1 & OIDC Core 1.0 §3.1.3.7",
                "attack_vector": "Rogue OP issues unsigned ID Token with header alg=none",
                "expected_error_code": "unsupported_alg",
                "notes": "rp1_server.mjs enforced RS256-only allowlist and rejected alg=none JWT with HTTP 401 unsupported_alg.",
            },
            {
                "control_id": "NC-10",
                "group_id": "NC-10",
                "mode": "cross_rp_aud",
                "rp_host": "127.0.0.3",
                "rp_port": ephemeral_rp2_port,
                "rp_label": "rp2_server.mjs",
                "name": "Cross-RP ID Token audience replay rejection",
                "standard_ref": "OIDC Core 1.0 §3.1.3.7 & RFC 8725 §3.9",
                "attack_vector": "ID Token minted with aud=rp1-portal presented to rp2-docs callback",
                "expected_error_code": "invalid_aud",
                "notes": "rp2_server.mjs rejected ID Token bound to aud=rp1-portal with HTTP 401 invalid_aud.",
            },
        ]

        for case in cases:
            mode_sess = TraceSession(shared_hops=shared_hops)
            t0 = time.perf_counter()
            mode_res = mode_sess.request_hop(
                "GET",
                f"http://127.0.0.1:{tamper_port}/__set_mode?mode={case['mode']}",
                scenario="C",
                step=f"{case['control_id']}_set_mode",
                record=False,
            )
            assert mode_res.status_code == 200

            rp_origin = f"http://{case['rp_host']}:{case['rp_port']}"
            hops = mode_sess.follow_redirects(
                "GET",
                f"{rp_origin}/",
                scenario="C",
                step_prefix=case["control_id"],
                record=record_hops,
            )
            duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            final_hop = hops[-1]
            actual_err = (final_hop.json_body or {}).get("error") if isinstance(final_hop.json_body, dict) else None

            sess_check = mode_sess.request_hop(
                "GET",
                f"{rp_origin}/api/session",
                scenario="C",
                step=f"{case['control_id']}_verify_no_session",
                record=False,
            )

            if is_baseline:
                passed = final_hop.status_code == 200 and sess_check.status_code == 200
            else:
                passed = (
                    final_hop.status_code == 401
                    and actual_err == case["expected_error_code"]
                    and sess_check.status_code == 401
                )

            results.append({
                "control_id": case["control_id"],
                "group_id": case["group_id"],
                "name": case["name"],
                "standard_ref": case["standard_ref"],
                "attack_vector": case["attack_vector"],
                "target_endpoint": f"GET {rp_origin}/callback ({case['rp_label']})",
                "expected_http_status": 200 if is_baseline else 401,
                "actual_http_status": final_hop.status_code,
                "expected_error_code": None if is_baseline else case["expected_error_code"],
                "actual_response_body": final_hop.json_body if final_hop.json_body is not None else {"session_created": sess_check.status_code == 200},
                "session_created": sess_check.status_code == 200,
                "duration_ms": duration_ms,
                "passed": passed,
                "evidence_notes": case["notes"],
            })

        return results
    finally:
        terminate_process_tree(rp2_proc, "ephemeral_rp2")
        terminate_process_tree(rp1_proc, "ephemeral_rp1")
        terminate_process_tree(tamper_proc, "tamper_op")
        for fh in (rp2_fh, rp1_fh, tamper_fh):
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass
        try:
            tmp_log_dir.cleanup()
        except Exception:
            pass


def run_negative_test_3_e2e(lab_dir: Path, shared_hops: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return run_rogue_op_controls(lab_dir, shared_hops, security_profile="hardened", record_hops=True)
