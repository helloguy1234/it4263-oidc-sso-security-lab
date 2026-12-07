from __future__ import annotations

import asyncio
import base64
import hashlib
import http.client
import json
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

import websockets.asyncio.client

from harness.process_manager import (
    EDGE_EXE,
    build_clean_env,
    find_free_port,
    terminate_process_tree,
)


class CDPClient:
    def __init__(self, ws: Any) -> None:
        self.ws = ws
        self._id = 0
        self.events: list[dict[str, Any]] = []

    async def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._id += 1
        cmd_id = self._id
        await self.ws.send(json.dumps({"id": cmd_id, "method": method, "params": params or {}}))
        while True:
            raw = await asyncio.wait_for(self.ws.recv(), timeout=15.0)
            msg = json.loads(raw)
            if "method" in msg and "id" not in msg:
                self.events.append(msg)
                continue
            if msg.get("id") == cmd_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP error on {method}: {msg['error']}")
                return msg.get("result", {})


def _discover_page_ws_url(cdp_port: int, proc: subprocess.Popen[bytes], timeout: float = 12.0) -> str:
    deadline = time.monotonic() + timeout
    last_err = "no response"
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"Edge exited prematurely with code {proc.returncode}")
        conn = None
        try:
            conn = http.client.HTTPConnection("127.0.0.1", cdp_port, timeout=2.0)
            conn.request("GET", "/json/list")
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            if resp.status == 200:
                targets = json.loads(body)
                page_targets = [
                    t for t in targets
                    if t.get("type") == "page" and t.get("webSocketDebuggerUrl")
                ]
                if page_targets:
                    return str(page_targets[0]["webSocketDebuggerUrl"])
                last_err = f"no page targets yet in {len(targets)} targets"
        except Exception as exc:
            last_err = str(exc)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        time.sleep(0.15)
    raise TimeoutError(f"Timed out discovering Edge CDP page target: {last_err}")


async def _wait_for_page_state(
    cdp: CDPClient,
    expected_origin: str,
    expected_path: str | None = None,
    required_text: str | None = None,
    required_href_substr: str | None = None,
    timeout: float = 12.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_state: dict[str, Any] = {}
    js = """(() => ({
      origin: location.origin,
      path: location.pathname,
      href: location.href,
      ready: document.readyState,
      text: document.body ? document.body.innerText : '',
      len: document.body ? document.body.innerText.trim().length : 0
    }))()"""
    while time.monotonic() < deadline:
        res = await cdp.call("Runtime.evaluate", {"expression": js, "returnByValue": True})
        val = (res.get("result") or {}).get("value") or {}
        last_state = val
        if val.get("ready") == "complete" and val.get("origin") == expected_origin and val.get("len", 0) > 0:
            path_ok = expected_path is None or val.get("path") == expected_path
            text_ok = required_text is None or required_text in val.get("text", "")
            href_ok = required_href_substr is None or required_href_substr in val.get("href", "")
            if path_ok and text_ok and href_ok:
                await asyncio.sleep(0.25)
                return val
        await asyncio.sleep(0.15)
    raise TimeoutError(
        f"Timed out waiting for origin={expected_origin} path={expected_path} "
        f"required_text={required_text!r} href_substr={required_href_substr!r}. "
        f"Last state: origin={last_state.get('origin')} path={last_state.get('path')} href={last_state.get('href')}"
    )


def _save_and_validate_png(b64_data: str, out_path: Path) -> dict[str, Any]:
    raw = base64.b64decode(b64_data)
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        raise AssertionError(f"{out_path.name} does not have valid PNG signature")
    width, height = struct.unpack(">II", raw[16:24])
    if width != 1280 or height != 820:
        raise AssertionError(f"{out_path.name} unexpected dimensions {width}x{height} (expected 1280x820)")
    if len(raw) <= 10240:
        raise AssertionError(f"{out_path.name} suspiciously small ({len(raw)} bytes)")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(raw)
    return {
        "filename": out_path.name,
        "width": width,
        "height": height,
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


async def _run_cdp_walkthrough_async(screenshots_dir: Path) -> dict[str, Any]:
    cdp_port = find_free_port("127.0.0.1")
    edge_user_dir = Path(tempfile.mkdtemp(prefix="lab_sso_edge_"))
    edge_proc: subprocess.Popen[bytes] | None = None
    ws = None

    try:
        cmd = [
            EDGE_EXE,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--disable-extensions",
            "--no-first-run",
            "--no-default-browser-check",
            "--window-size=1280,820",
            f"--remote-debugging-port={cdp_port}",
            f"--user-data-dir={edge_user_dir}",
            "about:blank",
        ]
        edge_proc = subprocess.Popen(
            cmd,
            env=build_clean_env(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        )

        ws_url = _discover_page_ws_url(cdp_port, edge_proc)
        ws = await websockets.asyncio.client.connect(ws_url, max_size=16 * 1024 * 1024)
        cdp = CDPClient(ws)

        await cdp.call("Page.enable")
        await cdp.call("Network.enable")
        await cdp.call("Runtime.enable")
        await cdp.call(
            "Emulation.setDeviceMetricsOverride",
            {"width": 1280, "height": 820, "deviceScaleFactor": 1, "mobile": False},
        )

        screenshots_meta: list[dict[str, Any]] = []

        # 1. Visit RP1 -> redirects to OP /authorize login screen
        cdp.events.clear()
        await cdp.call("Page.navigate", {"url": "http://127.0.0.2:4001/"})
        await _wait_for_page_state(
            cdp,
            expected_origin="http://127.0.0.1:4000",
            expected_path="/authorize",
            required_text="Cổng Xác thực Tập trung OIDC",
        )
        shot1 = await cdp.call("Page.captureScreenshot", {"format": "png"})
        screenshots_meta.append(_save_and_validate_png(shot1["data"], screenshots_dir / "01_op_login.png"))

        # 2. Submit credentials on OP -> redirects back to RP1 /callback -> RP1 dashboard
        await cdp.call(
            "Runtime.evaluate",
            {
                "expression": """(() => {
                  document.querySelector('#username').value = 'sv001';
                  document.querySelector('#password').value = 'AnM@2026!';
                  document.querySelector('#login-submit').click();
                })()""",
                "returnByValue": True,
            },
        )
        await _wait_for_page_state(
            cdp,
            expected_origin="http://127.0.0.2:4001",
            expected_path="/",
            required_text="Nguyễn Văn An",
        )
        shot2 = await cdp.call("Page.captureScreenshot", {"format": "png"})
        screenshots_meta.append(_save_and_validate_png(shot2["data"], screenshots_dir / "02_rp1_logged_in.png"))

        # 3. Navigate to RP2 -> Silent SSO auto-login with ZERO POST /login requests
        ev_start = len(cdp.events)
        await cdp.call("Page.navigate", {"url": "http://127.0.0.3:4002/"})
        await _wait_for_page_state(
            cdp,
            expected_origin="http://127.0.0.3:4002",
            expected_path="/",
            required_text="Hệ thống Quản lý Tài liệu",
        )
        rp2_network_reqs = [
            ev.get("params", {}).get("request", {})
            for ev in cdp.events[ev_start:]
            if ev.get("method") == "Network.requestWillBeSent"
        ]
        login_posts = [
            r for r in rp2_network_reqs
            if r.get("method") == "POST" and "/login" in r.get("url", "")
        ]
        saw_op_authorize = any(
            r.get("method") == "GET" and r.get("url", "").startswith("http://127.0.0.1:4000/authorize")
            for r in rp2_network_reqs
        )
        saw_rp2_callback = any(
            r.get("method") == "GET" and r.get("url", "").startswith("http://127.0.0.3:4002/callback")
            for r in rp2_network_reqs
        )
        if len(login_posts) != 0:
            raise AssertionError(f"Expected 0 POST /login during RP2 SSO, observed {len(login_posts)}")
        if not saw_op_authorize or not saw_rp2_callback:
            raise AssertionError(
                f"Expected OP /authorize and RP2 /callback during silent SSO (authorize={saw_op_authorize}, callback={saw_rp2_callback})"
            )

        shot3 = await cdp.call("Page.captureScreenshot", {"format": "png"})
        screenshots_meta.append(_save_and_validate_png(shot3["data"], screenshots_dir / "03_rp2_sso_auto_logged_in.png"))

        # 4. Trigger RP2 Logout -> OP /logout (clears op_sso_sid + back-channel logout to RP1 & RP2) -> ?logged_out=1
        await cdp.call(
            "Runtime.evaluate",
            {
                "expression": "document.querySelector('#logout-btn').click()",
                "returnByValue": True,
            },
        )
        await _wait_for_page_state(
            cdp,
            expected_origin="http://127.0.0.3:4002",
            expected_path="/",
            required_text="Phiên đăng nhập SSO đã kết thúc",
            required_href_substr="logged_out=1",
        )
        shot4 = await cdp.call("Page.captureScreenshot", {"format": "png"})
        screenshots_meta.append(_save_and_validate_png(shot4["data"], screenshots_dir / "04_post_logout.png"))

        # 5. Confirm RP1 session is also dead in browser and redirects to OP login screen
        await cdp.call("Page.navigate", {"url": "http://127.0.0.2:4001/"})
        await _wait_for_page_state(
            cdp,
            expected_origin="http://127.0.0.1:4000",
            expected_path="/authorize",
            required_text="Cổng Xác thực Tập trung OIDC",
        )
        shot5 = await cdp.call("Page.captureScreenshot", {"format": "png"})
        screenshots_meta.append(_save_and_validate_png(shot5["data"], screenshots_dir / "05_post_logout_rp1_reauth.png"))

        return {
            "viewport": "1280x820",
            "scenario_b_browser_login_posts": len(login_posts),
            "scenario_b_saw_op_authorize": saw_op_authorize,
            "scenario_b_saw_rp2_callback": saw_rp2_callback,
            "post_logout_rp1_forces_login": True,
            "screenshots": screenshots_meta,
        }
    finally:
        if ws is not None:
            try:
                await ws.close()
            except Exception:
                pass
        terminate_process_tree(edge_proc, "msedge")
        time.sleep(0.3)
        shutil.rmtree(edge_user_dir, ignore_errors=True)


def run_edge_cdp_walkthrough(screenshots_dir: Path) -> dict[str, Any]:
    return asyncio.run(_run_cdp_walkthrough_async(screenshots_dir))
