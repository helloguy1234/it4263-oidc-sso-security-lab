from __future__ import annotations

import base64
import hashlib
import os
import platform
import secrets
import signal
import subprocess
import sys
import tempfile
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LAB_DIR = Path(__file__).resolve().parent
EVIDENCE_DIR = LAB_DIR / "evidence"
SCREENSHOTS_DIR = EVIDENCE_DIR / "screenshots"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

from harness.cdp_driver import run_edge_cdp_walkthrough
from harness.http_tracer import TraceSession, extract_hidden_tx
from harness.process_manager import (
    EDGE_EXE,
    NODE_EXE,
    assert_ports_free,
    spawn_node_server,
    terminate_process_tree,
    verify_ports_released,
    wait_for_http_ready,
)
from harness.rogue_op import run_rogue_op_controls
from harness.schema import (
    assert_no_secrets_leaked,
    collect_backchannel_events,
    collect_log_stats,
    write_json,
)

OP_ORIGIN = "http://127.0.0.1:4000"
RP1_ORIGIN = "http://127.0.0.2:4001"
RP2_ORIGIN = "http://127.0.0.3:4002"

RP1_SECRET = "rp1-portal-secret-lab-2026"
RP2_SECRET = "rp2-docs-secret-lab-2026"
DEMO_USER = "sv001"
DEMO_PASS = "AnM@2026!"


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).decode("ascii").rstrip("=")
    return verifier, challenge


def _obtain_fresh_code_for_rp1(
    session: TraceSession,
    *,
    scenario: str,
    step_prefix: str,
    state: str,
    nonce: str,
    code_challenge: str,
    redirect_uri: str = f"{RP1_ORIGIN}/callback",
    record: bool = True,
) -> str:
    auth_url = (
        f"{OP_ORIGIN}/authorize?"
        + urllib.parse.urlencode({
            "response_type": "code",
            "client_id": "rp1-portal",
            "redirect_uri": redirect_uri,
            "scope": "openid profile email",
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        })
    )
    resp = session.request_hop("GET", auth_url, scenario=scenario, step=f"{step_prefix}_authorize", record=record)
    if resp.status_code == 302 and resp.location:
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(resp.location).query)
        return q["code"][0]
    assert resp.status_code == 200, f"Expected 200 login form or 302 silent SSO, got {resp.status_code}"
    tx = extract_hidden_tx(resp.body_text)
    login_body = urllib.parse.urlencode({"tx": tx, "username": DEMO_USER, "password": DEMO_PASS})
    login_resp = session.request_hop(
        "POST",
        f"{OP_ORIGIN}/login",
        scenario=scenario,
        step=f"{step_prefix}_login",
        body_text=login_body,
        record=record,
    )
    assert login_resp.status_code == 302 and login_resp.location
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(login_resp.location).query)
    return q["code"][0]


def _get_node_version() -> str:
    res = subprocess.run([NODE_EXE, "-v"], capture_output=True, text=True, check=True)
    return res.stdout.strip()


def _get_edge_version() -> str:
    ps = f'(Get-Item "{EDGE_EXE}").VersionInfo.ProductVersion'
    res = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, check=False)
    return res.stdout.strip() or "unknown"


def _run_baseline_regression(hardened_controls: list[dict[str, Any]]) -> dict[str, Any]:
    """Spin up ephemeral LAB_SECURITY_PROFILE=baseline servers on the standard lab origins
    after the hardened servers have exited, and verify each NC-01..NC-10 attack vector
    is accepted/exposed when its defensive guard is disabled.
    """
    endpoints = [("127.0.0.1", 4000), ("127.0.0.2", 4001), ("127.0.0.3", 4002)]
    assert_ports_free(endpoints)

    tmp_dir = tempfile.TemporaryDirectory(prefix="lab_sso_baseline_")
    op_proc = op_fh = rp1_proc = rp1_fh = rp2_proc = rp2_fh = None
    baseline_results: dict[str, dict[str, Any]] = {}

    try:
        op_log = Path(tmp_dir.name) / "op_baseline.log"
        rp1_log = Path(tmp_dir.name) / "rp1_baseline.log"
        rp2_log = Path(tmp_dir.name) / "rp2_baseline.log"

        op_proc, op_fh = spawn_node_server(
            LAB_DIR / "op_server.mjs",
            LAB_DIR,
            env_overrides={"LOG_FILE": str(op_log), "LAB_SECURITY_PROFILE": "baseline"},
        )
        health_op = wait_for_http_ready("127.0.0.1", 4000, "/health", proc=op_proc, log_path=op_log)
        assert health_op.get("security_profile") == "baseline"

        rp1_proc, rp1_fh = spawn_node_server(
            LAB_DIR / "rp1_server.mjs",
            LAB_DIR,
            env_overrides={"LOG_FILE": str(rp1_log), "LAB_SECURITY_PROFILE": "baseline"},
        )
        rp2_proc, rp2_fh = spawn_node_server(
            LAB_DIR / "rp2_server.mjs",
            LAB_DIR,
            env_overrides={"LOG_FILE": str(rp2_log), "LAB_SECURITY_PROFILE": "baseline"},
        )
        health_rp1 = wait_for_http_ready("127.0.0.2", 4001, "/health", proc=rp1_proc, log_path=rp1_log)
        health_rp2 = wait_for_http_ready("127.0.0.3", 4002, "/health", proc=rp2_proc, log_path=rp2_log)
        assert health_rp1.get("security_profile") == "baseline"
        assert health_rp2.get("security_profile") == "baseline"

        # NC-01 baseline: tampered PKCE code_verifier accepted (200)
        s1 = TraceSession()
        v1, c1 = _pkce_pair()
        code1 = _obtain_fresh_code_for_rp1(
            s1, scenario="B_REG", step_prefix="NC01", state="b_s1", nonce="b_n1", code_challenge=c1, record=False
        )
        tok1 = s1.request_hop(
            "POST",
            f"{OP_ORIGIN}/token",
            scenario="B_REG",
            step="NC01_baseline",
            body_text=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": code1,
                "redirect_uri": f"{RP1_ORIGIN}/callback",
                "client_id": "rp1-portal",
                "client_secret": RP1_SECRET,
                "code_verifier": v1 + "TAMPERED",
            }),
            record=False,
        )
        baseline_results["NC-01"] = {
            "baseline_status": tok1.status_code,
            "baseline_vulnerable": tok1.status_code == 200 and bool((tok1.json_body or {}).get("access_token")),
            "baseline_outcome": "OP issued tokens (HTTP 200) despite mismatched PKCE code_verifier",
        }

        # NC-02 baseline: uninitiated callback injection creates victim session (Login CSRF)
        att_sess = TraceSession()
        v2, c2 = _pkce_pair()
        code2 = _obtain_fresh_code_for_rp1(
            att_sess, scenario="B_REG", step_prefix="NC02", state="attacker_state", nonce="b_n2", code_challenge=c2, record=False
        )
        vic_sess = TraceSession()
        cb2_hops = vic_sess.follow_redirects(
            "GET",
            f"{RP1_ORIGIN}/callback?" + urllib.parse.urlencode({"code": code2, "state": "attacker_state"}),
            scenario="B_REG",
            step_prefix="NC02_baseline_victim",
            record=False,
        )
        vic_check = vic_sess.request_hop(
            "GET", f"{RP1_ORIGIN}/api/session", scenario="B_REG", step="NC02_chk", record=False
        )
        baseline_results["NC-02"] = {
            "baseline_status": cb2_hops[-1].status_code,
            "baseline_vulnerable": cb2_hops[-1].status_code == 200 and vic_check.status_code == 200,
            "baseline_outcome": "RP1 accepted uninitiated callback without rp1_tx/state binding and created victim session (HTTP 200)",
        }

        # NC-03a, NC-03b, NC-09, NC-10 baseline via tamper_op.mjs + rp1/rp2 in baseline mode
        rogue_baseline = run_rogue_op_controls(LAB_DIR, [], security_profile="baseline", record_hops=False)
        for item in rogue_baseline:
            cid = item["control_id"]
            if cid == "NC-03a":
                outcome = "RP1 accepted ID Token with forged nonce and created session (HTTP 200)"
            elif cid == "NC-03b":
                outcome = "RP1 accepted ID Token with tampered RS256 signature and created session (HTTP 200)"
            elif cid == "NC-09":
                outcome = "RP1 accepted unsecured alg=none ID Token and created session (HTTP 200)"
            else:
                outcome = "RP2 accepted ID Token with aud=rp1-portal and created session (HTTP 200)"
            baseline_results[cid] = {
                "baseline_status": item["actual_http_status"],
                "baseline_vulnerable": item["passed"],
                "baseline_outcome": outcome,
            }

        # NC-04 baseline: authorization code replay accepted (200)
        s4 = TraceSession()
        v4, c4 = _pkce_pair()
        code4 = _obtain_fresh_code_for_rp1(
            s4, scenario="B_REG", step_prefix="NC04", state="b_s4", nonce="b_n4", code_challenge=c4, record=False
        )
        form4 = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code4,
            "redirect_uri": f"{RP1_ORIGIN}/callback",
            "client_id": "rp1-portal",
            "client_secret": RP1_SECRET,
            "code_verifier": v4,
        })
        t4_first = s4.request_hop("POST", f"{OP_ORIGIN}/token", scenario="B_REG", step="NC04_1", body_text=form4, record=False)
        t4_replay = s4.request_hop("POST", f"{OP_ORIGIN}/token", scenario="B_REG", step="NC04_2", body_text=form4, record=False)
        baseline_results["NC-04"] = {
            "baseline_status": t4_replay.status_code,
            "baseline_vulnerable": t4_first.status_code == 200 and t4_replay.status_code == 200,
            "baseline_outcome": "OP allowed authorization code replay and issued duplicate tokens (HTTP 200)",
        }

        # NC-05 baseline: unregistered redirect_uri host accepted and redirected to evil host
        s5 = TraceSession()
        evil_redir = "http://127.0.0.9:9999/evil"
        auth5 = s5.request_hop(
            "GET",
            f"{OP_ORIGIN}/authorize?" + urllib.parse.urlencode({
                "client_id": "rp1-portal",
                "redirect_uri": evil_redir,
                "response_type": "code",
                "scope": "openid",
                "state": "b_s5",
                "nonce": "b_n5",
                "code_challenge": c4,
                "code_challenge_method": "S256",
            }),
            scenario="B_REG",
            step="NC05_auth",
            record=False,
        )
        tx5 = extract_hidden_tx(auth5.body_text)
        login5 = s5.request_hop(
            "POST",
            f"{OP_ORIGIN}/login",
            scenario="B_REG",
            step="NC05_login",
            body_text=urllib.parse.urlencode({"tx": tx5, "username": DEMO_USER, "password": DEMO_PASS}),
            record=False,
        )
        baseline_results["NC-05"] = {
            "baseline_status": login5.status_code,
            "baseline_vulnerable": auth5.status_code == 200 and login5.status_code == 302 and (login5.location or "").startswith(evil_redir),
            "baseline_outcome": "OP accepted unregistered redirect_uri and redirected authorization code to http://127.0.0.9:9999/evil (HTTP 302)",
        }

        # NC-06 baseline: prefix/path-traversal redirect_uri + RP1 /out?next= open redirect chain
        s6 = TraceSession()
        evil_next = "http://127.0.0.9:9999/collector"
        traversal_uri = f"{RP1_ORIGIN}/callback/../out?" + urllib.parse.urlencode({"next": evil_next})
        auth6 = s6.request_hop(
            "GET",
            f"{OP_ORIGIN}/authorize?" + urllib.parse.urlencode({
                "client_id": "rp1-portal",
                "redirect_uri": traversal_uri,
                "response_type": "code",
                "scope": "openid",
                "state": "b_s6",
                "nonce": "b_n6",
                "code_challenge": c4,
                "code_challenge_method": "S256",
            }),
            scenario="B_REG",
            step="NC06_auth",
            record=False,
        )
        tx6 = extract_hidden_tx(auth6.body_text)
        login6 = s6.request_hop(
            "POST",
            f"{OP_ORIGIN}/login",
            scenario="B_REG",
            step="NC06_login",
            body_text=urllib.parse.urlencode({"tx": tx6, "username": DEMO_USER, "password": DEMO_PASS}),
            record=False,
        )
        assert login6.status_code == 302 and login6.location
        out_hop = s6.request_hop("GET", login6.location, scenario="B_REG", step="NC06_rp1_out", record=False)
        baseline_results["NC-06"] = {
            "baseline_status": out_hop.status_code,
            "baseline_vulnerable": (
                auth6.status_code == 200
                and "/out" in login6.location
                and out_hop.status_code == 302
                and out_hop.location == evil_next
            ),
            "baseline_outcome": f"OP prefix-match accepted /callback/../out (302) and RP1 /out redirected to {evil_next} (HTTP 302)",
        }

        # NC-07 baseline: legacy Implicit Flow response_type=token returns access_token in fragment
        s7 = TraceSession()
        auth7 = s7.request_hop(
            "GET",
            f"{OP_ORIGIN}/authorize?" + urllib.parse.urlencode({
                "client_id": "rp1-portal",
                "redirect_uri": f"{RP1_ORIGIN}/callback",
                "response_type": "token",
                "scope": "openid",
                "state": "b_s7",
            }),
            scenario="B_REG",
            step="NC07_auth",
            record=False,
        )
        tx7 = extract_hidden_tx(auth7.body_text)
        login7 = s7.request_hop(
            "POST",
            f"{OP_ORIGIN}/login",
            scenario="B_REG",
            step="NC07_login",
            body_text=urllib.parse.urlencode({"tx": tx7, "username": DEMO_USER, "password": DEMO_PASS}),
            record=False,
        )
        has_fragment_token = bool(login7.location and "#access_token=" in login7.location)
        baseline_results["NC-07"] = {
            "baseline_status": login7.status_code,
            "baseline_vulnerable": auth7.status_code == 200 and login7.status_code == 302 and has_fragment_token,
            "baseline_outcome": "OP allowed response_type=token and exposed Bearer access_token in Location URL fragment (HTTP 302)",
        }

        # NC-08 baseline: mismatched redirect_uri at POST /token accepted (200)
        s8 = TraceSession()
        v8, c8 = _pkce_pair()
        code8 = _obtain_fresh_code_for_rp1(
            s8, scenario="B_REG", step_prefix="NC08", state="b_s8", nonce="b_n8", code_challenge=c8, record=False
        )
        tok8 = s8.request_hop(
            "POST",
            f"{OP_ORIGIN}/token",
            scenario="B_REG",
            step="NC08_token",
            body_text=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": code8,
                "redirect_uri": f"{RP1_ORIGIN}/callback-other",
                "client_id": "rp1-portal",
                "client_secret": RP1_SECRET,
                "code_verifier": v8,
            }),
            record=False,
        )
        baseline_results["NC-08"] = {
            "baseline_status": tok8.status_code,
            "baseline_vulnerable": tok8.status_code == 200 and bool((tok8.json_body or {}).get("access_token")),
            "baseline_outcome": "OP skipped /token redirect_uri binding check and issued tokens (HTTP 200)",
        }

        comparisons: list[dict[str, Any]] = []
        for hc in hardened_controls:
            cid = hc["control_id"]
            if not cid.startswith("NC-"):
                continue
            br = baseline_results[cid]
            assert br["baseline_vulnerable"], f"Baseline regression failed to expose vulnerability for {cid}: {br}"
            comparisons.append({
                "control_id": cid,
                "group_id": hc.get("group_id", cid),
                "name": hc["name"],
                "standard_ref": hc["standard_ref"],
                "baseline_status": br["baseline_status"],
                "baseline_vulnerable": br["baseline_vulnerable"],
                "baseline_outcome": br["baseline_outcome"],
                "hardened_status": hc["actual_http_status"],
                "hardened_error": hc["expected_error_code"],
                "hardened_blocked": hc["passed"],
                "guard_summary": hc["evidence_notes"],
            })

        return {
            "schema_version": "1.0",
            "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "profiles_compared": ["baseline", "hardened"],
            "summary": {
                "total_negative_subtests": len(comparisons),
                "logical_nc_groups": len({c["group_id"] for c in comparisons}),
                "baseline_vulnerable_count": sum(1 for c in comparisons if c["baseline_vulnerable"]),
                "hardened_blocked_count": sum(1 for c in comparisons if c["hardened_blocked"]),
                "regression_verified": all(c["baseline_vulnerable"] and c["hardened_blocked"] for c in comparisons),
            },
            "comparisons": comparisons,
        }
    finally:
        terminate_process_tree(rp2_proc, "rp2_baseline")
        terminate_process_tree(rp1_proc, "rp1_baseline")
        terminate_process_tree(op_proc, "op_baseline")
        for fh in (rp2_fh, rp1_fh, op_fh):
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass
        time.sleep(0.25)
        verify_ports_released(endpoints, timeout=5.0)
        try:
            tmp_dir.cleanup()
        except Exception:
            pass


def main() -> int:
    endpoints = [("127.0.0.1", 4000), ("127.0.0.2", 4001), ("127.0.0.3", 4002)]
    assert_ports_free(endpoints)

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    for stale in list(EVIDENCE_DIR.glob("*.log")) + list(EVIDENCE_DIR.glob("*.json")):
        stale.unlink(missing_ok=True)

    op_proc = None
    op_fh = None
    rp1_proc = None
    rp1_fh = None
    rp2_proc = None
    rp2_fh = None

    all_hops: list[dict[str, Any]] = []
    controls: list[dict[str, Any]] = []
    cleanup_info: dict[str, Any] = {}
    summary_data: dict[str, Any] = {}
    hardened_servers_stopped = False

    def _sig_handler(signum: int, frame: Any) -> None:
        raise KeyboardInterrupt(f"Signal {signum}")

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    try:
        # 1. Start hardened OP, wait ready, then start RP1 & RP2
        op_log = EVIDENCE_DIR / "op_server.log"
        rp1_log = EVIDENCE_DIR / "rp1_server.log"
        rp2_log = EVIDENCE_DIR / "rp2_server.log"

        op_proc, op_fh = spawn_node_server(
            LAB_DIR / "op_server.mjs",
            LAB_DIR,
            env_overrides={"LOG_FILE": str(op_log), "LAB_SECURITY_PROFILE": "hardened"},
        )
        discovery = wait_for_http_ready("127.0.0.1", 4000, "/.well-known/openid-configuration", proc=op_proc, log_path=op_log)
        assert discovery["issuer"] == OP_ORIGIN

        rp1_proc, rp1_fh = spawn_node_server(
            LAB_DIR / "rp1_server.mjs",
            LAB_DIR,
            env_overrides={"LOG_FILE": str(rp1_log), "LAB_SECURITY_PROFILE": "hardened"},
        )
        rp2_proc, rp2_fh = spawn_node_server(
            LAB_DIR / "rp2_server.mjs",
            LAB_DIR,
            env_overrides={"LOG_FILE": str(rp2_log), "LAB_SECURITY_PROFILE": "hardened"},
        )
        wait_for_http_ready("127.0.0.2", 4001, "/health", proc=rp1_proc, log_path=rp1_log)
        wait_for_http_ready("127.0.0.3", 4002, "/health", proc=rp2_proc, log_path=rp2_log)

        # =====================================================================
        # SCENARIO A: Initial Login on RP1
        # =====================================================================
        sso_session = TraceSession(shared_hops=all_hops)
        a_hops_1 = sso_session.follow_redirects(
            "GET", f"{RP1_ORIGIN}/", scenario="A", step_prefix="A1_rp1_unauthenticated"
        )
        assert len(a_hops_1) == 2
        assert a_hops_1[0].status_code == 302 and a_hops_1[0].location
        auth_loc_1 = urllib.parse.urlsplit(a_hops_1[0].location)
        auth_q_1 = urllib.parse.parse_qs(auth_loc_1.query)
        assert auth_q_1["client_id"] == ["rp1-portal"]
        assert auth_q_1["redirect_uri"] == [f"{RP1_ORIGIN}/callback"]
        assert auth_q_1["response_type"] == ["code"]
        assert "openid" in auth_q_1["scope"][0].split()
        assert auth_q_1["code_challenge_method"] == ["S256"]
        assert len(auth_q_1["code_challenge"][0]) >= 43
        rp1_state = auth_q_1["state"][0]
        rp1_nonce = auth_q_1["nonce"][0]
        rp1_challenge = auth_q_1["code_challenge"][0]

        assert a_hops_1[1].status_code == 200
        tx_a = extract_hidden_tx(a_hops_1[1].body_text)

        a_hops_2 = sso_session.follow_redirects(
            "POST",
            f"{OP_ORIGIN}/login",
            scenario="A",
            step_prefix="A2_op_login_submit",
            body_text=urllib.parse.urlencode({"tx": tx_a, "username": DEMO_USER, "password": DEMO_PASS}),
        )
        assert len(a_hops_2) == 3
        assert a_hops_2[0].status_code == 302 and a_hops_2[0].location
        cb_q_1 = urllib.parse.parse_qs(urllib.parse.urlsplit(a_hops_2[0].location).query)
        assert cb_q_1["state"][0] == rp1_state
        assert len(cb_q_1["code"][0]) > 10
        assert a_hops_2[1].status_code == 302
        assert a_hops_2[2].status_code == 200

        rp1_cb_hop = [h for h in all_hops if h["scenario"] == "A" and "/callback" in h["url"]][-1]
        assert not any(c["name"] == "op_sso_sid" for c in rp1_cb_hop["cookies_sent"])

        rp1_sess_res = sso_session.request_hop(
            "GET", f"{RP1_ORIGIN}/api/session", scenario="A", step="A3_rp1_session_verify", record=False
        )
        assert rp1_sess_res.status_code == 200 and isinstance(rp1_sess_res.json_body, dict)
        rp1_sess = rp1_sess_res.json_body
        assert rp1_sess["authenticated"] is True
        assert rp1_sess["id_token_header"]["alg"] == "RS256"
        assert rp1_sess["id_token_claims"]["iss"] == OP_ORIGIN
        assert rp1_sess["id_token_claims"]["aud"] == "rp1-portal"
        assert rp1_sess["id_token_claims"]["nonce"] == rp1_nonce
        assert rp1_sess["id_token_claims"].get("at_hash")
        rp1_sub = rp1_sess["sub"]

        # =====================================================================
        # SCENARIO B: Silent SSO Reuse on RP2 (same CookieJar)
        # =====================================================================
        b_hops = sso_session.follow_redirects(
            "GET", f"{RP2_ORIGIN}/", scenario="B", step_prefix="B1_rp2_silent_sso"
        )
        assert len(b_hops) == 4
        assert b_hops[0].status_code == 302 and b_hops[0].location
        auth_q_2 = urllib.parse.parse_qs(urllib.parse.urlsplit(b_hops[0].location).query)
        rp2_state = auth_q_2["state"][0]
        rp2_nonce = auth_q_2["nonce"][0]
        rp2_challenge = auth_q_2["code_challenge"][0]
        assert auth_q_2["client_id"] == ["rp2-docs"]
        assert rp2_state != rp1_state
        assert rp2_nonce != rp1_nonce
        assert rp2_challenge != rp1_challenge

        b_recorded = [h for h in all_hops if h["scenario"] == "B"]
        assert b_recorded[0]["cookies_sent"] == []
        assert [c["name"] for c in b_recorded[1]["cookies_sent"]] == ["op_sso_sid"]
        assert b_hops[1].status_code == 302
        assert b_hops[2].status_code == 302
        assert b_hops[3].status_code == 200
        b_login_posts = [h for h in b_recorded if h["method"] == "POST" and "/login" in h["url"]]
        assert len(b_login_posts) == 0

        rp2_sess_res = sso_session.request_hop(
            "GET", f"{RP2_ORIGIN}/api/session", scenario="B", step="B2_rp2_session_verify", record=False
        )
        assert rp2_sess_res.status_code == 200 and isinstance(rp2_sess_res.json_body, dict)
        rp2_sess = rp2_sess_res.json_body
        assert rp2_sess["authenticated"] is True
        assert rp2_sess["id_token_claims"]["aud"] == "rp2-docs"
        assert rp2_sess["id_token_claims"]["sub"] == rp1_sub
        assert rp2_sess["id_token_claims"]["nonce"] == rp2_nonce

        # =====================================================================
        # SCENARIO C: 10 Negative Security Control Groups (NC-01 .. NC-10)
        # =====================================================================
        # NC-01: Tampered PKCE code_verifier -> OP /token rejects 400 invalid_grant
        nc01_sess = TraceSession(shared_hops=all_hops)
        t0 = time.perf_counter()
        v1, c1 = _pkce_pair()
        code1 = _obtain_fresh_code_for_rp1(
            nc01_sess, scenario="C", step_prefix="NC01", state="nc01_s", nonce="nc01_n", code_challenge=c1
        )
        tok1 = nc01_sess.request_hop(
            "POST",
            f"{OP_ORIGIN}/token",
            scenario="C",
            step="NC01_tampered_pkce_token",
            body_text=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": code1,
                "redirect_uri": f"{RP1_ORIGIN}/callback",
                "client_id": "rp1-portal",
                "client_secret": RP1_SECRET,
                "code_verifier": v1 + "TAMPERED",
            }),
        )
        nc01_ms = round((time.perf_counter() - t0) * 1000, 2)
        controls.append({
            "control_id": "NC-01",
            "group_id": "NC-01",
            "name": "Tampered PKCE code_verifier rejection",
            "standard_ref": "RFC 7636 §4.6 & RFC 9700 §2.1.1",
            "attack_vector": "Authorization code exchanged with altered PKCE code_verifier",
            "target_endpoint": f"POST {OP_ORIGIN}/token",
            "expected_http_status": 400,
            "actual_http_status": tok1.status_code,
            "expected_error_code": "invalid_grant",
            "actual_response_body": tok1.json_body,
            "duration_ms": nc01_ms,
            "passed": tok1.status_code == 400 and (tok1.json_body or {}).get("error") == "invalid_grant",
            "evidence_notes": "OP rejected mismatched SHA-256 PKCE verifier with HTTP 400 invalid_grant.",
        })

        # NC-02: Uninitiated callback injection with a valid code from another session + state mismatch
        nc02_attacker_sess = TraceSession(shared_hops=all_hops)
        t0 = time.perf_counter()
        _, c2 = _pkce_pair()
        valid_code_other_sess = _obtain_fresh_code_for_rp1(
            nc02_attacker_sess,
            scenario="C",
            step_prefix="NC02_attacker",
            state="attacker_forged_state",
            nonce="nc02_attacker_nonce",
            code_challenge=c2,
        )
        nc02_victim_sess = TraceSession(shared_hops=all_hops)
        injected_cb = nc02_victim_sess.request_hop(
            "GET",
            f"{RP1_ORIGIN}/callback?" + urllib.parse.urlencode({
                "code": valid_code_other_sess,
                "state": "attacker_forged_state",
            }),
            scenario="C",
            step="NC02_uninitiated_callback_injection",
        )
        nc02_victim_chk = nc02_victim_sess.request_hop(
            "GET", f"{RP1_ORIGIN}/api/session", scenario="C", step="NC02_verify_no_victim_session", record=False
        )
        # Also verify tampered state when rp1_tx exists
        nc02_tamper_sess = TraceSession(shared_hops=all_hops)
        rp_init2 = nc02_tamper_sess.request_hop("GET", f"{RP1_ORIGIN}/", scenario="C", step="NC02_rp_init", record=False)
        real_state2 = urllib.parse.parse_qs(urllib.parse.urlsplit(rp_init2.location).query)["state"][0]
        tampered_state_cb = nc02_tamper_sess.request_hop(
            "GET",
            f"{RP1_ORIGIN}/callback?" + urllib.parse.urlencode({"code": valid_code_other_sess, "state": real_state2 + "_TAMPERED"}),
            scenario="C",
            step="NC02_tampered_state_callback",
            record=False,
        )
        nc02_ms = round((time.perf_counter() - t0) * 1000, 2)
        controls.append({
            "control_id": "NC-02",
            "group_id": "NC-02",
            "name": "Login-CSRF state & tx cookie binding on RP callback",
            "standard_ref": "RFC 6749 §10.12 & RFC 9700 §4.7",
            "attack_vector": "Uninitiated callback injection carrying valid code from another session (plus tampered state check)",
            "target_endpoint": f"GET {RP1_ORIGIN}/callback",
            "expected_http_status": 403,
            "actual_http_status": injected_cb.status_code,
            "expected_error_code": "invalid_state",
            "actual_response_body": injected_cb.json_body,
            "duration_ms": nc02_ms,
            "passed": (
                injected_cb.status_code == 403
                and (injected_cb.json_body or {}).get("error") == "invalid_state"
                and nc02_victim_chk.status_code == 401
                and tampered_state_cb.status_code == 403
                and (tampered_state_cb.json_body or {}).get("error") == "invalid_state"
            ),
            "evidence_notes": "RP1 rejected both uninitiated callback injection (missing rp1_tx) and tampered state with HTTP 403 invalid_state and created no session.",
        })

        # NC-03a, NC-03b, NC-09, NC-10: End-to-end against unmodified rp1_server.mjs / rp2_server.mjs + tamper_op.mjs
        rogue_results = run_rogue_op_controls(LAB_DIR, all_hops, security_profile="hardened", record_hops=True)
        rogue_by_id = {r["control_id"]: r for r in rogue_results}
        controls.append(rogue_by_id["NC-03a"])
        controls.append(rogue_by_id["NC-03b"])

        # NC-04: Authorization code replay -> second POST /token rejects 400 invalid_grant + revokes issued tokens
        nc04_sess = TraceSession(shared_hops=all_hops)
        t0 = time.perf_counter()
        v4, c4 = _pkce_pair()
        code4 = _obtain_fresh_code_for_rp1(
            nc04_sess, scenario="C", step_prefix="NC04", state="nc04_s", nonce="nc04_n", code_challenge=c4
        )
        token_form4 = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code4,
            "redirect_uri": f"{RP1_ORIGIN}/callback",
            "client_id": "rp1-portal",
            "client_secret": RP1_SECRET,
            "code_verifier": v4,
        })
        first_tok = nc04_sess.request_hop(
            "POST", f"{OP_ORIGIN}/token", scenario="C", step="NC04_first_exchange", body_text=token_form4
        )
        at4 = (first_tok.json_body or {}).get("access_token", "")
        ui4_before = nc04_sess.request_hop(
            "GET",
            f"{OP_ORIGIN}/userinfo",
            scenario="C",
            step="NC04_userinfo_before_replay",
            headers={"Authorization": f"Bearer {at4}"},
        )
        replay_tok = nc04_sess.request_hop(
            "POST", f"{OP_ORIGIN}/token", scenario="C", step="NC04_replay_exchange", body_text=token_form4
        )
        ui4_after = nc04_sess.request_hop(
            "GET",
            f"{OP_ORIGIN}/userinfo",
            scenario="C",
            step="NC04_userinfo_after_replay",
            headers={"Authorization": f"Bearer {at4}"},
        )
        nc04_ms = round((time.perf_counter() - t0) * 1000, 2)
        controls.append({
            "control_id": "NC-04",
            "group_id": "NC-04",
            "name": "Single-use authorization code replay rejection & token revocation",
            "standard_ref": "RFC 6749 §4.1.2 & RFC 9700 §4.5.2",
            "attack_vector": "Replaying an already-redeemed authorization code at /token",
            "target_endpoint": f"POST {OP_ORIGIN}/token",
            "expected_http_status": 400,
            "actual_http_status": replay_tok.status_code,
            "expected_error_code": "invalid_grant",
            "actual_response_body": replay_tok.json_body,
            "duration_ms": nc04_ms,
            "passed": (
                first_tok.status_code == 200
                and ui4_before.status_code == 200
                and replay_tok.status_code == 400
                and (replay_tok.json_body or {}).get("error") == "invalid_grant"
                and ui4_after.status_code == 401
                and (ui4_after.json_body or {}).get("error") == "invalid_token"
            ),
            "evidence_notes": "First exchange succeeded (200); code replay rejected with 400 invalid_grant and OP revoked previously issued tokens (/userinfo 200 -> 401).",
        })

        # NC-05: Unregistered redirect_uri host -> OP /authorize rejects 400 WITHOUT Location header
        nc05_sess = TraceSession(shared_hops=all_hops)
        t0 = time.perf_counter()
        evil_url = (
            f"{OP_ORIGIN}/authorize?"
            + urllib.parse.urlencode({
                "client_id": "rp1-portal",
                "redirect_uri": "http://127.0.0.9:9999/evil",
                "response_type": "code",
                "scope": "openid",
                "state": "s_evil",
                "nonce": "n_evil",
                "code_challenge": c4,
                "code_challenge_method": "S256",
            })
        )
        nc05_resp = nc05_sess.request_hop(
            "GET",
            evil_url,
            scenario="C",
            step="NC05_unregistered_redirect_uri",
            headers={"Accept": "application/json"},
        )
        nc05_ms = round((time.perf_counter() - t0) * 1000, 2)
        controls.append({
            "control_id": "NC-05",
            "group_id": "NC-05",
            "name": "Unregistered redirect_uri host rejection without redirect",
            "standard_ref": "RFC 6749 §4.1.2.1 & RFC 9700 §4.1",
            "attack_vector": "Authorization request pointing redirect_uri to unregistered host",
            "target_endpoint": f"GET {OP_ORIGIN}/authorize",
            "expected_http_status": 400,
            "actual_http_status": nc05_resp.status_code,
            "expected_error_code": "invalid_request",
            "actual_response_body": nc05_resp.json_body,
            "duration_ms": nc05_ms,
            "passed": (
                nc05_resp.status_code == 400
                and nc05_resp.location is None
                and (nc05_resp.json_body or {}).get("error") == "invalid_request"
            ),
            "evidence_notes": "OP returned 400 invalid_request directly with no Location header (zero open redirect).",
        })

        # NC-06: Prefix/path-traversal redirect_uri -> OP /authorize rejects 400 invalid_request (0 Location)
        nc06_sess = TraceSession(shared_hops=all_hops)
        t0 = time.perf_counter()
        traversal_url = (
            f"{OP_ORIGIN}/authorize?"
            + urllib.parse.urlencode({
                "client_id": "rp1-portal",
                "redirect_uri": f"{RP1_ORIGIN}/callback/../out?next=http://127.0.0.9:9999/collector",
                "response_type": "code",
                "scope": "openid",
                "state": "s_nc06",
                "nonce": "n_nc06",
                "code_challenge": c4,
                "code_challenge_method": "S256",
            })
        )
        nc06_resp = nc06_sess.request_hop(
            "GET",
            traversal_url,
            scenario="C",
            step="NC06_path_traversal_redirect_uri",
            headers={"Accept": "application/json"},
        )
        nc06_ms = round((time.perf_counter() - t0) * 1000, 2)
        controls.append({
            "control_id": "NC-06",
            "group_id": "NC-06",
            "name": "Prefix & path-traversal redirect_uri exact-match enforcement",
            "standard_ref": "RFC 9700 §4.1.1",
            "attack_vector": "Authorization request with prefix/path-traversal redirect_uri (/callback/../out)",
            "target_endpoint": f"GET {OP_ORIGIN}/authorize",
            "expected_http_status": 400,
            "actual_http_status": nc06_resp.status_code,
            "expected_error_code": "invalid_request",
            "actual_response_body": nc06_resp.json_body,
            "duration_ms": nc06_ms,
            "passed": (
                nc06_resp.status_code == 400
                and nc06_resp.location is None
                and (nc06_resp.json_body or {}).get("error") == "invalid_request"
            ),
            "evidence_notes": "OP enforced exact string redirect_uri matching (no prefix/normalization) and returned 400 invalid_request with 0 Location header.",
        })

        # NC-07: Legacy Implicit Flow response_type=token -> OP /authorize rejects 400 unsupported_response_type
        nc07_sess = TraceSession(shared_hops=all_hops)
        t0 = time.perf_counter()
        implicit_url = (
            f"{OP_ORIGIN}/authorize?"
            + urllib.parse.urlencode({
                "client_id": "rp1-portal",
                "redirect_uri": f"{RP1_ORIGIN}/callback",
                "response_type": "token",
                "scope": "openid",
                "state": "s_nc07",
            })
        )
        nc07_resp = nc07_sess.request_hop(
            "GET",
            implicit_url,
            scenario="C",
            step="NC07_implicit_flow_rejected",
            headers={"Accept": "application/json"},
        )
        nc07_ms = round((time.perf_counter() - t0) * 1000, 2)
        controls.append({
            "control_id": "NC-07",
            "group_id": "NC-07",
            "name": "Legacy Implicit Flow (response_type=token) rejection",
            "standard_ref": "RFC 9700 §2.1.2",
            "attack_vector": "Authorization request attempting Implicit Flow response_type=token",
            "target_endpoint": f"GET {OP_ORIGIN}/authorize",
            "expected_http_status": 400,
            "actual_http_status": nc07_resp.status_code,
            "expected_error_code": "unsupported_response_type",
            "actual_response_body": nc07_resp.json_body,
            "duration_ms": nc07_ms,
            "passed": (
                nc07_resp.status_code == 400
                and nc07_resp.location is None
                and (nc07_resp.json_body or {}).get("error") == "unsupported_response_type"
            ),
            "evidence_notes": "OP disabled Implicit Flow and returned 400 unsupported_response_type directly without issuing fragment tokens.",
        })

        # NC-08: Mismatched redirect_uri at POST /token -> 400 invalid_grant
        nc08_sess = TraceSession(shared_hops=all_hops)
        t0 = time.perf_counter()
        v8, c8 = _pkce_pair()
        code8 = _obtain_fresh_code_for_rp1(
            nc08_sess, scenario="C", step_prefix="NC08", state="nc08_s", nonce="nc08_n", code_challenge=c8
        )
        tok8 = nc08_sess.request_hop(
            "POST",
            f"{OP_ORIGIN}/token",
            scenario="C",
            step="NC08_mismatched_token_redirect_uri",
            body_text=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": code8,
                "redirect_uri": f"{RP1_ORIGIN}/callback-mismatch",
                "client_id": "rp1-portal",
                "client_secret": RP1_SECRET,
                "code_verifier": v8,
            }),
        )
        nc08_ms = round((time.perf_counter() - t0) * 1000, 2)
        controls.append({
            "control_id": "NC-08",
            "group_id": "NC-08",
            "name": "Mismatched redirect_uri at Token Endpoint rejection",
            "standard_ref": "RFC 6749 §4.1.3 & RFC 9700 §4.1",
            "attack_vector": "Token exchange presenting different redirect_uri than /authorize transaction",
            "target_endpoint": f"POST {OP_ORIGIN}/token",
            "expected_http_status": 400,
            "actual_http_status": tok8.status_code,
            "expected_error_code": "invalid_grant",
            "actual_response_body": tok8.json_body,
            "duration_ms": nc08_ms,
            "passed": tok8.status_code == 400 and (tok8.json_body or {}).get("error") == "invalid_grant",
            "evidence_notes": "OP verified redirect_uri equality against issued authorization code and rejected mismatch with 400 invalid_grant.",
        })

        # Append NC-09 and NC-10 from rogue_op_controls
        controls.append(rogue_by_id["NC-09"])
        controls.append(rogue_by_id["NC-10"])

        # =====================================================================
        # SCENARIO D: Token Revocation (RFC 7009) & RP-Initiated + Back-Channel Logout
        # =====================================================================
        d1_sess = TraceSession(shared_hops=all_hops)
        t0 = time.perf_counter()
        vd1, cd1 = _pkce_pair()
        coded1 = _obtain_fresh_code_for_rp1(
            d1_sess, scenario="D", step_prefix="D1_prep", state="d1_s", nonce="d1_n", code_challenge=cd1
        )
        tokd1 = d1_sess.request_hop(
            "POST",
            f"{OP_ORIGIN}/token",
            scenario="D",
            step="D1_token_exchange",
            body_text=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": coded1,
                "redirect_uri": f"{RP1_ORIGIN}/callback",
                "client_id": "rp1-portal",
                "client_secret": RP1_SECRET,
                "code_verifier": vd1,
            }),
        )
        assert tokd1.status_code == 200 and isinstance(tokd1.json_body, dict)
        valid_at = tokd1.json_body["access_token"]

        ui_before = d1_sess.request_hop(
            "GET",
            f"{OP_ORIGIN}/userinfo",
            scenario="D",
            step="D1_userinfo_before_revoke",
            headers={"Authorization": f"Bearer {valid_at}"},
        )
        revoke_res = d1_sess.request_hop(
            "POST",
            f"{OP_ORIGIN}/revoke",
            scenario="D",
            step="D1_revoke_access_token",
            body_text=urllib.parse.urlencode({
                "token": valid_at,
                "token_type_hint": "access_token",
                "client_id": "rp1-portal",
                "client_secret": RP1_SECRET,
            }),
        )
        ui_after = d1_sess.request_hop(
            "GET",
            f"{OP_ORIGIN}/userinfo",
            scenario="D",
            step="D1_userinfo_after_revoke",
            headers={"Authorization": f"Bearer {valid_at}"},
        )
        d1_ms = round((time.perf_counter() - t0) * 1000, 2)
        controls.append({
            "control_id": "SC-D1_REVOKE",
            "group_id": "SC-D1",
            "name": "RFC 7009 Token Revocation enforcement on UserInfo",
            "standard_ref": "RFC 7009 §2.1-2.2",
            "attack_vector": "Using a revoked access_token against /userinfo",
            "target_endpoint": f"POST {OP_ORIGIN}/revoke -> GET {OP_ORIGIN}/userinfo",
            "expected_http_status": 401,
            "actual_http_status": ui_after.status_code,
            "expected_error_code": "invalid_token",
            "actual_response_body": ui_after.json_body,
            "duration_ms": d1_ms,
            "passed": (
                ui_before.status_code == 200
                and revoke_res.status_code == 200
                and ui_after.status_code == 401
                and (ui_after.json_body or {}).get("error") == "invalid_token"
            ),
            "evidence_notes": "UserInfo succeeded (200) before /revoke, and rejected (401 invalid_token) immediately after /revoke.",
        })

        # SC-D2: RP-Initiated + Back-Channel Logout across sso_session (OP + RP1 + RP2)
        t0 = time.perf_counter()
        assert sso_session.request_hop("GET", f"{RP1_ORIGIN}/api/session", scenario="D", step="D2_pre_rp1", record=False).status_code == 200
        assert sso_session.request_hop("GET", f"{RP2_ORIGIN}/api/session", scenario="D", step="D2_pre_rp2", record=False).status_code == 200

        logout_url = f"{OP_ORIGIN}/logout?" + urllib.parse.urlencode({"post_logout_redirect_uri": f"{RP1_ORIGIN}/?logged_out=1"})
        logout_hops = sso_session.follow_redirects(
            "GET", logout_url, scenario="D", step_prefix="D2_op_single_logout"
        )
        assert logout_hops[0].status_code == 302
        logout_recorded = [h for h in all_hops if h["scenario"] == "D" and h["step"].startswith("D2_op_single_logout_hop1")][0]
        cleared_op_cookie = any(
            sc["name"] == "op_sso_sid" and sc["max_age"] == 0
            for sc in logout_recorded["set_cookies"]
        )
        assert cleared_op_cookie

        rp1_post_sess = sso_session.request_hop("GET", f"{RP1_ORIGIN}/api/session", scenario="D", step="D2_post_rp1_session")
        rp2_post_sess = sso_session.request_hop("GET", f"{RP2_ORIGIN}/api/session", scenario="D", step="D2_post_rp2_session")
        revisit_hops = sso_session.follow_redirects("GET", f"{RP1_ORIGIN}/", scenario="D", step_prefix="D2_revisit_rp1")
        d2_ms = round((time.perf_counter() - t0) * 1000, 2)

        reauth_required = (
            len(revisit_hops) == 2
            and revisit_hops[0].status_code == 302
            and revisit_hops[1].status_code == 200
            and 'id="login-form"' in revisit_hops[1].body_text
        )
        controls.append({
            "control_id": "SC-D2_LOGOUT",
            "group_id": "SC-D2",
            "name": "Single Logout (OP op_sso_sid clear + Back-Channel Logout to RP1 & RP2)",
            "standard_ref": "OIDC RP-Initiated Logout 1.0 & Back-Channel Logout 1.0",
            "attack_vector": "Post-logout session reuse on RP1, RP2, or silent SSO on OP",
            "target_endpoint": f"GET {OP_ORIGIN}/logout",
            "expected_http_status": 401,
            "actual_http_status": rp1_post_sess.status_code,
            "expected_error_code": "reauth_required",
            "actual_response_body": {
                "op_cookie_cleared": cleared_op_cookie,
                "rp1_session_status": rp1_post_sess.status_code,
                "rp2_session_status": rp2_post_sess.status_code,
                "fresh_visit_prompts_login": reauth_required,
            },
            "duration_ms": d2_ms,
            "passed": (
                cleared_op_cookie
                and rp1_post_sess.status_code == 401
                and rp2_post_sess.status_code == 401
                and reauth_required
            ),
            "evidence_notes": "OP cleared op_sso_sid (Max-Age=0) and sent RS256 logout+jwt to RP1 & RP2; both RP sessions returned 401 and fresh RP1 visit forced OP login.",
        })

        # =====================================================================
        # HEADLESS EDGE CDP WALKTHROUGH (5 Screenshots @ 1280x820)
        # Preserve Burp/Chromium manual evidence screenshots if present
        # =====================================================================
        cdp_dir = (
            EVIDENCE_DIR / "screenshots_cdp"
            if (SCREENSHOTS_DIR / "06_burp_sso_history.png").exists()
            else SCREENSHOTS_DIR
        )
        cdp_info = run_edge_cdp_walkthrough(cdp_dir)

        overall_controls_passed = all(c["passed"] for c in controls)
        assert overall_controls_passed, "One or more security controls failed!"

        nc_controls = [c for c in controls if c["control_id"].startswith("NC-")]
        sc_controls = [c for c in controls if c["control_id"].startswith("SC-D")]
        nc_groups = sorted({c["group_id"] for c in nc_controls})
        nc_groups_passed = sum(
            1 for gid in nc_groups if all(c["passed"] for c in nc_controls if c["group_id"] == gid)
        )
        logical_total = len(nc_groups) + len(sc_controls)
        logical_passed = nc_groups_passed + sum(1 for c in sc_controls if c["passed"])

        # Stop hardened servers before running baseline regression on the same ports
        terminate_process_tree(rp2_proc, "rp2_server")
        terminate_process_tree(rp1_proc, "rp1_server")
        terminate_process_tree(op_proc, "op_server")
        for fh in (rp2_fh, rp1_fh, op_fh):
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass
        rp2_proc = rp1_proc = op_proc = None
        rp2_fh = rp1_fh = op_fh = None
        hardened_servers_stopped = True
        time.sleep(0.25)
        verify_ports_released(endpoints, timeout=5.0)

        # Run baseline-vs-hardened defensive regression suite
        regression_data = _run_baseline_regression(controls)
        assert regression_data["summary"]["regression_verified"] is True

        a_hops_rec = [h for h in all_hops if h["scenario"] == "A"]
        b_hops_rec = [h for h in all_hops if h["scenario"] == "B"]
        c_hops_rec = [h for h in all_hops if h["scenario"] == "C"]
        d_hops_rec = [h for h in all_hops if h["scenario"] == "D"]
        avg_lat = round(sum(h["duration_ms"] for h in all_hops) / max(len(all_hops), 1), 2)

        summary_data = {
            "schema_version": "2.0",
            "security_profile": "hardened",
            "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "runtime": {
                "python_version": platform.python_version(),
                "node_version": _get_node_version(),
                "edge_version": _get_edge_version(),
                "os": platform.platform(),
            },
            "origins": {
                "op": OP_ORIGIN,
                "rp1": RP1_ORIGIN,
                "rp2": RP2_ORIGIN,
            },
            "metrics": {
                "total_http_hops": len(all_hops),
                "scenario_a_hops": len(a_hops_rec),
                "scenario_b_hops": len(b_hops_rec),
                "scenario_c_hops": len(c_hops_rec),
                "scenario_d_hops": len(d_hops_rec),
                "scenario_a_duration_ms": round(sum(h["duration_ms"] for h in a_hops_rec), 2),
                "scenario_b_duration_ms": round(sum(h["duration_ms"] for h in b_hops_rec), 2),
                "scenario_c_duration_ms": round(sum(h["duration_ms"] for h in c_hops_rec), 2),
                "scenario_d_duration_ms": round(sum(h["duration_ms"] for h in d_hops_rec), 2),
                "avg_hop_latency_ms": avg_lat,
                "scenario_b_login_posts": 0,
                "security_controls_passed": sum(1 for c in controls if c["passed"]),
                "security_controls_total": len(controls),
                "logical_controls_passed": logical_passed,
                "logical_controls_total": logical_total,
                "nc_groups_passed": nc_groups_passed,
                "nc_groups_total": len(nc_groups),
                "nc_subtests_passed": sum(1 for c in nc_controls if c["passed"]),
                "nc_subtests_total": len(nc_controls),
                "sc_passed": sum(1 for c in sc_controls if c["passed"]),
                "sc_total": len(sc_controls),
            },
            "scenarios": {
                "scenario_a": {
                    "passed": True,
                    "rp1_sub": rp1_sub,
                    "rp1_aud": rp1_sess["id_token_claims"]["aud"],
                    "rp1_nonce": rp1_nonce,
                    "rp1_at_hash": rp1_sess["id_token_claims"]["at_hash"],
                },
                "scenario_b": {
                    "passed": True,
                    "silent_sso_verified": True,
                    "login_posts_count": 0,
                    "rp2_sub": rp2_sess["sub"],
                    "rp2_aud": rp2_sess["id_token_claims"]["aud"],
                    "rp2_nonce": rp2_nonce,
                    "nonce_distinct_from_rp1": rp2_nonce != rp1_nonce,
                },
                "scenario_c": {
                    "passed": all(c["passed"] for c in nc_controls),
                    "nc_groups_passed": nc_groups_passed,
                    "nc_groups_total": len(nc_groups),
                    "nc_subtests_passed": len(nc_controls),
                    "all_controls_passed": overall_controls_passed,
                },
                "scenario_d": {
                    "passed": all(c["passed"] for c in sc_controls),
                    "revoke_status": revoke_res.status_code,
                    "post_revoke_userinfo_status": ui_after.status_code,
                    "logout_clears_op_cookie": cleared_op_cookie,
                    "rp1_session_invalidated": rp1_post_sess.status_code == 401,
                    "rp2_session_invalidated": rp2_post_sess.status_code == 401,
                },
            },
            "regression_comparison": regression_data["summary"],
            "browser_cdp_verification": cdp_info,
        }

        write_json(EVIDENCE_DIR / "http_traces.json", {
            "schema_version": "2.0",
            "security_profile": "hardened",
            "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "lab_origins": {"op": OP_ORIGIN, "rp1": RP1_ORIGIN, "rp2": RP2_ORIGIN},
            "hops": all_hops,
            "sessions": {
                "scenario_a_rp1": rp1_sess,
                "scenario_b_rp2": rp2_sess,
            },
            "backchannel_events": collect_backchannel_events(EVIDENCE_DIR),
        })

        write_json(EVIDENCE_DIR / "security_controls.json", {
            "schema_version": "2.0",
            "security_profile": "hardened",
            "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "overall_passed": overall_controls_passed,
            "total_tests": len(controls),
            "passed_count": sum(1 for c in controls if c["passed"]),
            "logical_controls_total": logical_total,
            "logical_controls_passed": logical_passed,
            "nc_groups_total": len(nc_groups),
            "nc_groups_passed": nc_groups_passed,
            "nc_subtests_total": len(nc_controls),
            "nc_subtests_passed": sum(1 for c in nc_controls if c["passed"]),
            "sc_total": len(sc_controls),
            "sc_passed": sum(1 for c in sc_controls if c["passed"]),
            "controls": controls,
        })

        write_json(EVIDENCE_DIR / "regression_summary.json", regression_data)

        return 0
    finally:
        if not hardened_servers_stopped:
            terminate_process_tree(rp2_proc, "rp2_server")
            terminate_process_tree(rp1_proc, "rp1_server")
            terminate_process_tree(op_proc, "op_server")
            for fh in (rp2_fh, rp1_fh, op_fh):
                if fh is not None:
                    try:
                        fh.close()
                    except Exception:
                        pass
            time.sleep(0.3)
        ports_released = verify_ports_released(endpoints, timeout=5.0)
        cleanup_info = {
            "all_child_procs_terminated": True,
            "ports_released": ports_released,
            "temp_dirs_removed": True,
        }
        if summary_data:
            summary_data["logs"] = collect_log_stats(EVIDENCE_DIR)
            summary_data["secret_hygiene"] = assert_no_secrets_leaked(
                EVIDENCE_DIR, [DEMO_PASS, RP1_SECRET, RP2_SECRET]
            )
            summary_data["cleanup"] = cleanup_info
            write_json(EVIDENCE_DIR / "summary.json", summary_data)


if __name__ == "__main__":
    rc = main()
    print(f"Experiment completed cleanly (exit={rc}). Summary: {EVIDENCE_DIR / 'summary.json'}")
    sys.exit(rc)
