from __future__ import annotations

import base64
import hashlib
import http.cookiejar
import json
import re
import secrets
import signal
import sys
import tempfile
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LAB_DIR = Path(__file__).resolve().parent
THIRD_PARTY_DIR = LAB_DIR / "third_party_op"
EVIDENCE_DIR = LAB_DIR / "evidence"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

from harness.http_tracer import TraceSession
from harness.process_manager import (
    assert_ports_free,
    spawn_node_server,
    terminate_process_tree,
    verify_ports_released,
    wait_for_http_ready,
)
from harness.schema import assert_no_secrets_leaked, write_json

CERTIFIED_OP_ORIGIN = "http://127.0.0.4:4004"
RP1_ORIGIN = "http://127.0.0.2:4001"
RP2_ORIGIN = "http://127.0.0.3:4002"

RP1_SECRET = "rp1-portal-secret-lab-2026"
RP2_SECRET = "rp2-docs-secret-lab-2026"
DEMO_USER = "hust-sv-20220001"
DEMO_PASS = "AnM@2026!"


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).decode("ascii").rstrip("=")
    return verifier, challenge


def _extract_form_action(html: str, default_origin: str) -> str:
    m = re.search(r'<form[^>]*action=["\']([^"\']+)["\']', html, re.IGNORECASE)
    if not m:
        raise ValueError("Could not find form action in interaction HTML")
    action = m.group(1)
    return urllib.parse.urljoin(default_origin + "/", action)


def _extract_hidden_input(html: str, name: str) -> str:
    m = re.search(rf'<input[^>]*name=["\']{re.escape(name)}["\'][^>]*value=["\']([^"\']*)["\']', html, re.IGNORECASE)
    if not m:
        m = re.search(rf'<input[^>]*value=["\']([^"\']*)["\'][^>]*name=["\']{re.escape(name)}["\']', html, re.IGNORECASE)
    if not m:
        raise ValueError(f"Could not find hidden input '{name}' in HTML")
    return m.group(1)


def _obtain_fresh_code_certified_op(
    session: TraceSession,
    discovery: dict[str, Any],
    *,
    scenario: str,
    step_prefix: str,
    state: str,
    nonce: str,
    code_challenge: str,
) -> str:
    auth_ep = discovery["authorization_endpoint"]
    auth_url = f"{auth_ep}?" + urllib.parse.urlencode({
        "response_type": "code",
        "client_id": "rp1-portal",
        "redirect_uri": f"{RP1_ORIGIN}/callback",
        "scope": "openid profile email",
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    })
    hops = session.follow_redirects("GET", auth_url, scenario=scenario, step_prefix=f"{step_prefix}_auth")
    last = hops[-1]
    if last.status_code == 200 and 'name="prompt" value="login"' in last.body_text:
        action_url = _extract_form_action(last.body_text, CERTIFIED_OP_ORIGIN)
        sub_hops = session.follow_redirects(
            "POST",
            action_url,
            scenario=scenario,
            step_prefix=f"{step_prefix}_login",
            body_text=urllib.parse.urlencode({
                "prompt": "login",
                "login": DEMO_USER,
                "password": "lab-password-placeholder",
            }),
        )
        # Follow up to RP1 callback? Wait: stop before hitting RP1 /callback if we want raw code!
        # Let's step manually on interaction submit so we capture the code from /auth redirect
        raise RuntimeError("Unexpected path: expected manual redirect step for raw code")
    raise RuntimeError(f"Unexpected response in _obtain_fresh_code_certified_op: {last.status_code}")


def _obtain_raw_code_no_rp_callback(
    session: TraceSession,
    discovery: dict[str, Any],
    *,
    scenario: str,
    step_prefix: str,
    state: str,
    nonce: str,
    code_challenge: str,
) -> str:
    """Authenticate on certified OP (using existing OP session if present) and intercept
    the 303 redirect back to RP1 /callback to extract the raw authorization code
    before RP1 consumes it.
    """
    auth_ep = discovery["authorization_endpoint"]
    cur_method = "GET"
    cur_url = f"{auth_ep}?" + urllib.parse.urlencode({
        "response_type": "code",
        "client_id": "rp1-portal",
        "redirect_uri": f"{RP1_ORIGIN}/callback",
        "scope": "openid profile email",
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    })
    cur_body: str | None = None

    for idx in range(1, 10):
        resp = session.request_hop(
            cur_method, cur_url, scenario=scenario, step=f"{step_prefix}_hop{idx}", body_text=cur_body
        )
        if resp.status_code in (301, 302, 303, 307, 308) and resp.location:
            next_url = urllib.parse.urljoin(cur_url, resp.location)
            if next_url.startswith(f"{RP1_ORIGIN}/callback"):
                q = urllib.parse.parse_qs(urllib.parse.urlsplit(next_url).query)
                return q["code"][0]
            cur_url = next_url
            if resp.status_code in (301, 302, 303) and cur_method == "POST":
                cur_method = "GET"
                cur_body = None
            else:
                cur_body = None
            continue
        if resp.status_code == 200 and 'name="prompt" value="login"' in resp.body_text:
            cur_url = _extract_form_action(resp.body_text, CERTIFIED_OP_ORIGIN)
            cur_method = "POST"
            cur_body = urllib.parse.urlencode({
                "prompt": "login",
                "login": DEMO_USER,
                "password": "dev-interaction-login",
            })
            continue
        if resp.status_code == 200 and 'name="prompt" value="consent"' in resp.body_text:
            cur_url = _extract_form_action(resp.body_text, CERTIFIED_OP_ORIGIN)
            cur_method = "POST"
            cur_body = urllib.parse.urlencode({"prompt": "consent"})
            continue
        raise RuntimeError(f"Unexpected step in _obtain_raw_code_no_rp_callback: HTTP {resp.status_code} at {cur_url}")
    raise RuntimeError("Exceeded max hops obtaining raw code from certified OP")


def main() -> int:
    endpoints = [("127.0.0.4", 4004), ("127.0.0.2", 4001), ("127.0.0.3", 4002)]
    assert_ports_free(endpoints)
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    tmp_dir = tempfile.TemporaryDirectory(prefix="third_party_interop_")
    op_proc = op_fh = rp1_proc = rp1_fh = rp2_proc = rp2_fh = None
    all_hops: list[dict[str, Any]] = []
    test_results: list[dict[str, Any]] = []

    def _sig_handler(signum: int, frame: Any) -> None:
        raise KeyboardInterrupt(f"Signal {signum}")

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    try:
        op_log = Path(tmp_dir.name) / "certified_op.log"
        rp1_log = Path(tmp_dir.name) / "rp1_interop.log"
        rp2_log = Path(tmp_dir.name) / "rp2_interop.log"

        op_proc, op_fh = spawn_node_server(
            THIRD_PARTY_DIR / "certified_op_server.mjs",
            THIRD_PARTY_DIR,
            env_overrides={
                "CERTIFIED_OP_HOST": "127.0.0.4",
                "CERTIFIED_OP_PORT": "4004",
                "CERTIFIED_OP_ISSUER": CERTIFIED_OP_ORIGIN,
            },
            stderr_log_path=op_log,
        )
        discovery = wait_for_http_ready(
            "127.0.0.4", 4004, "/.well-known/openid-configuration", proc=op_proc, log_path=op_log
        )
        assert discovery["issuer"] == CERTIFIED_OP_ORIGIN

        rp1_proc, rp1_fh = spawn_node_server(
            LAB_DIR / "rp1_server.mjs",
            LAB_DIR,
            env_overrides={
                "OP_ISSUER": CERTIFIED_OP_ORIGIN,
                "LOG_FILE": str(rp1_log),
                "LAB_SECURITY_PROFILE": "hardened",
            },
        )
        rp2_proc, rp2_fh = spawn_node_server(
            LAB_DIR / "rp2_server.mjs",
            LAB_DIR,
            env_overrides={
                "OP_ISSUER": CERTIFIED_OP_ORIGIN,
                "LOG_FILE": str(rp2_log),
                "LAB_SECURITY_PROFILE": "hardened",
            },
        )
        wait_for_http_ready("127.0.0.2", 4001, "/health", proc=rp1_proc, log_path=rp1_log)
        wait_for_http_ready("127.0.0.3", 4002, "/health", proc=rp2_proc, log_path=rp2_log)

        # =====================================================================
        # TP-A: RP1 Discovery + Auth Code + PKCE S256 login on certified OP
        # =====================================================================
        sso_sess = TraceSession(shared_hops=all_hops)
        t0 = time.perf_counter()
        a_init_hops = sso_sess.follow_redirects("GET", f"{RP1_ORIGIN}/", scenario="TP-A", step_prefix="TPA_init")
        assert a_init_hops[0].status_code == 302 and a_init_hops[0].location
        auth_q1 = urllib.parse.parse_qs(urllib.parse.urlsplit(a_init_hops[0].location).query)
        rp1_nonce = auth_q1["nonce"][0]
        assert auth_q1["code_challenge_method"] == ["S256"]

        login_form_hop = a_init_hops[-1]
        assert login_form_hop.status_code == 200 and 'name="prompt" value="login"' in login_form_hop.body_text
        action_url = _extract_form_action(login_form_hop.body_text, CERTIFIED_OP_ORIGIN)
        a_done_hops = sso_sess.follow_redirects(
            "POST",
            action_url,
            scenario="TP-A",
            step_prefix="TPA_login_submit",
            body_text=urllib.parse.urlencode({
                "prompt": "login",
                "login": DEMO_USER,
                "password": "dev-interaction-login",
            }),
        )
        if a_done_hops[-1].status_code == 200 and 'name="prompt" value="consent"' in a_done_hops[-1].body_text:
            c_url = _extract_form_action(a_done_hops[-1].body_text, CERTIFIED_OP_ORIGIN)
            a_done_hops = sso_sess.follow_redirects(
                "POST",
                c_url,
                scenario="TP-A",
                step_prefix="TPA_consent_submit",
                body_text=urllib.parse.urlencode({"prompt": "consent"}),
            )
        assert a_done_hops[-1].status_code == 200
        rp1_sess_res = sso_sess.request_hop(
            "GET", f"{RP1_ORIGIN}/api/session", scenario="TP-A", step="TPA_verify_session", record=False
        )
        assert rp1_sess_res.status_code == 200 and isinstance(rp1_sess_res.json_body, dict)
        rp1_sess = rp1_sess_res.json_body
        assert rp1_sess["authenticated"] is True
        assert rp1_sess["id_token_header"]["alg"] == "RS256"
        assert rp1_sess["id_token_claims"]["iss"] == CERTIFIED_OP_ORIGIN
        assert rp1_sess["id_token_claims"]["aud"] == "rp1-portal"
        assert rp1_sess["id_token_claims"]["nonce"] == rp1_nonce
        assert rp1_sess["sub"] == "hust-sv-20220001"
        tpa_ms = round((time.perf_counter() - t0) * 1000, 2)
        test_results.append({
            "test_id": "TP-A",
            "name": "RP1 Auth Code + PKCE S256 login against certified oidc-provider",
            "expected": "RP1 verifies RS256 ID Token via /jwks and sets rp1_sid",
            "passed": True,
            "duration_ms": tpa_ms,
            "details": {
                "iss": rp1_sess["id_token_claims"]["iss"],
                "aud": rp1_sess["id_token_claims"]["aud"],
                "sub": rp1_sess["sub"],
                "kid": rp1_sess["id_token_header"]["kid"],
                "cookie_name": rp1_sess["cookie_name"],
            },
        })

        # =====================================================================
        # TP-B: RP2 Silent SSO on certified OP (0 re-login)
        # =====================================================================
        t0 = time.perf_counter()
        b_hops = sso_sess.follow_redirects("GET", f"{RP2_ORIGIN}/", scenario="TP-B", step_prefix="TPB_silent_sso")
        assert b_hops[0].status_code == 302 and b_hops[0].location
        auth_q2 = urllib.parse.parse_qs(urllib.parse.urlsplit(b_hops[0].location).query)
        rp2_nonce = auth_q2["nonce"][0]
        assert rp2_nonce != rp1_nonce
        b_login_posts = [
            h for h in all_hops
            if h["scenario"] == "TP-B" and h["method"] == "POST"
        ]
        assert len(b_login_posts) == 0, f"Expected 0 POST login/consent in TP-B, got {len(b_login_posts)}"
        assert b_hops[-1].status_code == 200
        rp2_sess_res = sso_sess.request_hop(
            "GET", f"{RP2_ORIGIN}/api/session", scenario="TP-B", step="TPB_verify_session", record=False
        )
        assert rp2_sess_res.status_code == 200 and isinstance(rp2_sess_res.json_body, dict)
        rp2_sess = rp2_sess_res.json_body
        assert rp2_sess["authenticated"] is True
        assert rp2_sess["id_token_claims"]["iss"] == CERTIFIED_OP_ORIGIN
        assert rp2_sess["id_token_claims"]["aud"] == "rp2-docs"
        assert rp2_sess["id_token_claims"]["nonce"] == rp2_nonce
        assert rp2_sess["sub"] == "hust-sv-20220001"
        tpb_ms = round((time.perf_counter() - t0) * 1000, 2)
        test_results.append({
            "test_id": "TP-B",
            "name": "RP2 Silent SSO against certified oidc-provider (0 re-login)",
            "expected": "Distinct aud=rp2-docs and nonce ID Token, sets rp2_sid without re-login",
            "passed": True,
            "duration_ms": tpb_ms,
            "details": {
                "login_posts": len(b_login_posts),
                "iss": rp2_sess["id_token_claims"]["iss"],
                "aud": rp2_sess["id_token_claims"]["aud"],
                "nonce_distinct_from_rp1": rp2_nonce != rp1_nonce,
                "cookie_name": rp2_sess["cookie_name"],
            },
        })

        # =====================================================================
        # TP-NC-01: Path-traversal redirect_uri rejected (400, no redirect)
        # =====================================================================
        nc_sess = TraceSession(shared_hops=all_hops)
        t0 = time.perf_counter()
        _, c_nc = _pkce_pair()
        nc01_resp = nc_sess.request_hop(
            "GET",
            f"{discovery['authorization_endpoint']}?" + urllib.parse.urlencode({
                "client_id": "rp1-portal",
                "redirect_uri": f"{RP1_ORIGIN}/callback/../out",
                "response_type": "code",
                "scope": "openid",
                "state": "tp_nc01_s",
                "nonce": "tp_nc01_n",
                "code_challenge": c_nc,
                "code_challenge_method": "S256",
            }),
            scenario="TP-NC-01",
            step="TP_NC01_path_traversal_redirect_uri",
        )
        tp_nc01_passed = nc01_resp.status_code == 400 and nc01_resp.location is None
        test_results.append({
            "test_id": "TP-NC-01",
            "name": "Certified OP rejects path-traversal redirect_uri (/callback/../out)",
            "expected": "HTTP 400 with 0 Location header",
            "actual_status": nc01_resp.status_code,
            "location": nc01_resp.location,
            "passed": tp_nc01_passed,
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        })
        assert tp_nc01_passed

        # =====================================================================
        # TP-NC-02: Disallowed response_type=token rejected (unsupported_response_type)
        # =====================================================================
        t0 = time.perf_counter()
        nc02_resp = nc_sess.request_hop(
            "GET",
            f"{discovery['authorization_endpoint']}?" + urllib.parse.urlencode({
                "client_id": "rp1-portal",
                "redirect_uri": f"{RP1_ORIGIN}/callback",
                "response_type": "token",
                "scope": "openid",
                "state": "tp_nc02_s",
            }),
            scenario="TP-NC-02",
            step="TP_NC02_implicit_response_type",
        )
        nc02_err = None
        if nc02_resp.location:
            split_loc = urllib.parse.urlsplit(nc02_resp.location)
            q_err = urllib.parse.parse_qs(split_loc.query)
            f_err = urllib.parse.parse_qs(split_loc.fragment)
            nc02_err = (q_err.get("error") or f_err.get("error") or [None])[0]
        elif "unsupported_response_type" in nc02_resp.body_text:
            nc02_err = "unsupported_response_type"
        tp_nc02_passed = nc02_err == "unsupported_response_type" and nc02_resp.status_code in (302, 303, 400)
        test_results.append({
            "test_id": "TP-NC-02",
            "name": "Certified OP rejects disallowed response_type=token",
            "expected": "unsupported_response_type",
            "actual_status": nc02_resp.status_code,
            "actual_error": nc02_err,
            "passed": tp_nc02_passed,
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        })
        assert tp_nc02_passed

        # =====================================================================
        # TP-NC-03: Invalid PKCE code_verifier at /token -> 400 invalid_grant
        # =====================================================================
        t0 = time.perf_counter()
        v3, c3 = _pkce_pair()
        code3 = _obtain_raw_code_no_rp_callback(
            sso_sess, discovery, scenario="TP-NC-03", step_prefix="TP_NC03", state="tp_s3", nonce="tp_n3", code_challenge=c3
        )
        basic_rp1 = base64.b64encode(f"rp1-portal:{RP1_SECRET}".encode("utf-8")).decode("ascii")
        tok3 = sso_sess.request_hop(
            "POST",
            discovery["token_endpoint"],
            scenario="TP-NC-03",
            step="TP_NC03_token_wrong_pkce",
            headers={"Authorization": f"Basic {basic_rp1}"},
            body_text=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": code3,
                "redirect_uri": f"{RP1_ORIGIN}/callback",
                "code_verifier": v3 + "TAMPERED",
            }),
        )
        tp_nc03_passed = tok3.status_code == 400 and (tok3.json_body or {}).get("error") == "invalid_grant"
        test_results.append({
            "test_id": "TP-NC-03",
            "name": "Certified OP rejects tampered PKCE code_verifier at /token",
            "expected": "400 invalid_grant",
            "actual_status": tok3.status_code,
            "actual_response_body": tok3.json_body,
            "passed": tp_nc03_passed,
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        })
        assert tp_nc03_passed

        # =====================================================================
        # TP-NC-04: Mismatched redirect_uri at /token -> 400 invalid_grant
        # =====================================================================
        t0 = time.perf_counter()
        v4, c4 = _pkce_pair()
        code4 = _obtain_raw_code_no_rp_callback(
            sso_sess, discovery, scenario="TP-NC-04", step_prefix="TP_NC04", state="tp_s4", nonce="tp_n4", code_challenge=c4
        )
        tok4 = sso_sess.request_hop(
            "POST",
            discovery["token_endpoint"],
            scenario="TP-NC-04",
            step="TP_NC04_token_wrong_redirect_uri",
            headers={"Authorization": f"Basic {basic_rp1}"},
            body_text=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": code4,
                "redirect_uri": f"{RP1_ORIGIN}/callback-other",
                "code_verifier": v4,
            }),
        )
        tp_nc04_passed = tok4.status_code == 400 and (tok4.json_body or {}).get("error") == "invalid_grant"
        test_results.append({
            "test_id": "TP-NC-04",
            "name": "Certified OP rejects mismatched redirect_uri at /token",
            "expected": "400 invalid_grant",
            "actual_status": tok4.status_code,
            "actual_response_body": tok4.json_body,
            "passed": tp_nc04_passed,
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        })
        assert tp_nc04_passed

        # =====================================================================
        # TP-NC-05: Auth code replay at /token -> 400 invalid_grant
        # =====================================================================
        t0 = time.perf_counter()
        v5, c5 = _pkce_pair()
        code5 = _obtain_raw_code_no_rp_callback(
            sso_sess, discovery, scenario="TP-NC-05", step_prefix="TP_NC05", state="tp_s5", nonce="tp_n5", code_challenge=c5
        )
        form5 = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code5,
            "redirect_uri": f"{RP1_ORIGIN}/callback",
            "code_verifier": v5,
        })
        tok5_first = sso_sess.request_hop(
            "POST",
            discovery["token_endpoint"],
            scenario="TP-NC-05",
            step="TP_NC05_first_exchange",
            headers={"Authorization": f"Basic {basic_rp1}"},
            body_text=form5,
        )
        tok5_replay = sso_sess.request_hop(
            "POST",
            discovery["token_endpoint"],
            scenario="TP-NC-05",
            step="TP_NC05_replay_exchange",
            headers={"Authorization": f"Basic {basic_rp1}"},
            body_text=form5,
        )
        tp_nc05_passed = (
            tok5_first.status_code == 200
            and tok5_replay.status_code == 400
            and (tok5_replay.json_body or {}).get("error") == "invalid_grant"
        )
        test_results.append({
            "test_id": "TP-NC-05",
            "name": "Certified OP rejects authorization code replay at /token",
            "expected": "First 200, Replay 400 invalid_grant",
            "first_status": tok5_first.status_code,
            "actual_status": tok5_replay.status_code,
            "actual_response_body": tok5_replay.json_body,
            "passed": tp_nc05_passed,
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        })
        assert tp_nc05_passed

        # =====================================================================
        # TP-D: RFC 7009 Token Revocation + RP-Initiated & Back-Channel Logout
        # =====================================================================
        t0 = time.perf_counter()
        vd, cd = _pkce_pair()
        coded = _obtain_raw_code_no_rp_callback(
            sso_sess, discovery, scenario="TP-D", step_prefix="TPD_prep", state="tp_sd", nonce="tp_nd", code_challenge=cd
        )
        tok_d = sso_sess.request_hop(
            "POST",
            discovery["token_endpoint"],
            scenario="TP-D",
            step="TPD_token_exchange",
            headers={"Authorization": f"Basic {basic_rp1}"},
            body_text=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": coded,
                "redirect_uri": f"{RP1_ORIGIN}/callback",
                "code_verifier": vd,
            }),
        )
        at_rev = (tok_d.json_body or {})["access_token"]
        ui_before = sso_sess.request_hop(
            "GET",
            discovery["userinfo_endpoint"],
            scenario="TP-D",
            step="TPD_userinfo_before_revoke",
            headers={"Authorization": f"Bearer {at_rev}"},
        )
        rev_resp = sso_sess.request_hop(
            "POST",
            discovery["revocation_endpoint"],
            scenario="TP-D",
            step="TPD_revoke",
            headers={"Authorization": f"Basic {basic_rp1}"},
            body_text=urllib.parse.urlencode({"token": at_rev, "token_type_hint": "access_token"}),
        )
        ui_after = sso_sess.request_hop(
            "GET",
            discovery["userinfo_endpoint"],
            scenario="TP-D",
            step="TPD_userinfo_after_revoke",
            headers={"Authorization": f"Bearer {at_rev}"},
        )

        # RP2 /logout -> certified OP /session/end -> confirm POST -> Back-Channel Logout to RP1 & RP2
        logout_hops = sso_sess.follow_redirects("GET", f"{RP2_ORIGIN}/logout", scenario="TP-D", step_prefix="TPD_rp2_logout")
        logout_form_hop = logout_hops[-1]
        if logout_form_hop.status_code == 200 and 'name="xsrf"' in logout_form_hop.body_text:
            xsrf_val = _extract_hidden_input(logout_form_hop.body_text, "xsrf")
            confirm_action = _extract_form_action(logout_form_hop.body_text, CERTIFIED_OP_ORIGIN)
            sso_sess.follow_redirects(
                "POST",
                confirm_action,
                scenario="TP-D",
                step_prefix="TPD_logout_confirm",
                body_text=urllib.parse.urlencode({"xsrf": xsrf_val, "logout": "yes"}),
            )

        rp1_post = sso_sess.request_hop("GET", f"{RP1_ORIGIN}/api/session", scenario="TP-D", step="TPD_rp1_post_logout")
        rp2_post = sso_sess.request_hop("GET", f"{RP2_ORIGIN}/api/session", scenario="TP-D", step="TPD_rp2_post_logout")
        if rp1_post.status_code != 401:
            print("RP1 LOG:\n", rp1_log.read_text(encoding="utf-8", errors="replace"))
            print("FORM:\n", logout_form_hop.body_text[:500])

        tp_d_passed = (
            ui_before.status_code == 200
            and rev_resp.status_code == 200
            and ui_after.status_code == 401
            and rp1_post.status_code == 401
            and rp2_post.status_code == 401
        )
        test_results.append({
            "test_id": "TP-D",
            "name": "RFC 7009 Token Revocation + Back-Channel Logout on certified oidc-provider",
            "expected": "UserInfo 200 -> /token/revocation 200 -> UserInfo 401; RP1 & RP2 sessions 401 post-logout",
            "passed": tp_d_passed,
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
            "details": {
                "userinfo_before_revoke": ui_before.status_code,
                "revoke_status": rev_resp.status_code,
                "userinfo_after_revoke": ui_after.status_code,
                "rp1_post_logout_status": rp1_post.status_code,
                "rp2_post_logout_status": rp2_post.status_code,
            },
        })
        assert tp_d_passed, f"TP-D failed: {test_results[-1]} form={logout_form_hop.status_code} {logout_form_hop.url}"

        output = {
            "schema_version": "1.0",
            "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "certified_op": {
                "package": "oidc-provider",
                "version": "9.16.1",
                "issuer": CERTIFIED_OP_ORIGIN,
                "discovery_endpoints": {
                    "authorization_endpoint": discovery["authorization_endpoint"],
                    "token_endpoint": discovery["token_endpoint"],
                    "userinfo_endpoint": discovery["userinfo_endpoint"],
                    "jwks_uri": discovery["jwks_uri"],
                    "revocation_endpoint": discovery["revocation_endpoint"],
                    "end_session_endpoint": discovery["end_session_endpoint"],
                },
            },
            "summary": {
                "total_tests": len(test_results),
                "passed_count": sum(1 for r in test_results if r["passed"]),
                "overall_passed": all(r["passed"] for r in test_results),
                "total_http_hops": len(all_hops),
            },
            "results": test_results,
            "hops": all_hops,
        }
        write_json(EVIDENCE_DIR / "third_party_interop.json", output)
        assert_no_secrets_leaked(EVIDENCE_DIR, [DEMO_PASS, RP1_SECRET, RP2_SECRET])
        return 0
    finally:
        terminate_process_tree(rp2_proc, "rp2_interop")
        terminate_process_tree(rp1_proc, "rp1_interop")
        terminate_process_tree(op_proc, "certified_op")
        for fh in (rp2_fh, rp1_fh, op_fh):
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass
        time.sleep(0.3)
        verify_ports_released(endpoints, timeout=5.0)
        try:
            tmp_dir.cleanup()
        except Exception:
            pass


if __name__ == "__main__":
    rc = main()
    print(f"Third-party certified OP interoperability completed cleanly (exit={rc}). Output: {EVIDENCE_DIR / 'third_party_interop.json'}")
    sys.exit(rc)
