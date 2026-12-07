from __future__ import annotations

import base64
import http.client
import http.cookiejar
import json
import re
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


class _RespAdapter:
    def __init__(self, msg: Any) -> None:
        self._msg = msg

    def info(self) -> Any:
        return self._msg


def decode_jwt_unverified(token: str) -> dict[str, Any] | None:
    if not isinstance(token, str):
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        def _b64_json(seg: str) -> Any:
            padded = seg + "=" * (-len(seg) % 4)
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
            return json.loads(raw.decode("utf-8"))

        return {"header": _b64_json(parts[0]), "claims": _b64_json(parts[1])}
    except Exception:
        return None


def mask_form_body(body_text: str | None) -> str | None:
    if not body_text:
        return None
    masked = re.sub(
        r"(^|&)(password|client_secret|code_verifier|refresh_token|access_token|token)=([^&]*)",
        r"\1\2=***REDACTED***",
        body_text,
    )
    return masked


def mask_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        lk = k.lower()
        if lk == "authorization":
            scheme = v.split(" ", 1)[0] if " " in v else "Auth"
            out[k] = f"{scheme} ***REDACTED***"
        elif lk == "cookie":
            pairs = []
            for item in v.split(";"):
                item = item.strip()
                if "=" in item:
                    ck, cv = item.split("=", 1)
                    preview = f"{cv[:8]}..." if len(cv) > 8 else cv
                    pairs.append(f"{ck}={preview}")
            out[k] = "; ".join(pairs)
        else:
            out[k] = v
    return out


def parse_set_cookie_metadata(raw_headers: list[tuple[str, str]], origin: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for k, v in raw_headers:
        if k.lower() != "set-cookie":
            continue
        segments = [s.strip() for s in v.split(";") if s.strip()]
        if not segments or "=" not in segments[0]:
            continue
        name, val = segments[0].split("=", 1)
        meta: dict[str, Any] = {
            "name": name.strip(),
            "value_preview": f"{val[:8]}..." if len(val) > 8 else val,
            "origin": origin,
            "http_only": False,
            "same_site": None,
            "path": None,
            "max_age": None,
        }
        for attr in segments[1:]:
            la = attr.lower()
            if la == "httponly":
                meta["http_only"] = True
            elif la.startswith("samesite="):
                meta["same_site"] = attr.split("=", 1)[1].strip()
            elif la.startswith("path="):
                meta["path"] = attr.split("=", 1)[1].strip()
            elif la.startswith("max-age="):
                try:
                    meta["max_age"] = int(attr.split("=", 1)[1].strip())
                except ValueError:
                    meta["max_age"] = attr.split("=", 1)[1].strip()
        results.append(meta)
    return results


def parse_cookie_names_sent(cookie_header: str | None) -> list[dict[str, str]]:
    if not cookie_header:
        return []
    items: list[dict[str, str]] = []
    for part in cookie_header.split(";"):
        part = part.strip()
        if "=" in part:
            name, val = part.split("=", 1)
            items.append({
                "name": name.strip(),
                "value_preview": f"{val[:8]}..." if len(val) > 8 else val,
            })
    return items


def extract_hidden_tx(html_text: str) -> str:
    m = re.search(r'<input[^>]*name=["\']tx["\'][^>]*value=["\']([^"\']+)["\']', html_text, re.IGNORECASE)
    if not m:
        m = re.search(r'<input[^>]*value=["\']([^"\']+)["\'][^>]*name=["\']tx["\']', html_text, re.IGNORECASE)
    if not m:
        raise ValueError("Could not find hidden tx input in OP login HTML")
    return m.group(1)


@dataclass
class HopResponse:
    status_code: int
    headers: dict[str, str]
    raw_headers: list[tuple[str, str]]
    body_text: str
    url: str
    location: str | None
    duration_ms: float
    json_body: Any | None


class TraceSession:
    def __init__(self, shared_hops: list[dict[str, Any]] | None = None) -> None:
        self.cookie_jar = http.cookiejar.CookieJar()
        self.hops: list[dict[str, Any]] = shared_hops if shared_hops is not None else []

    def request_hop(
        self,
        method: str,
        url: str,
        *,
        scenario: str,
        step: str,
        headers: dict[str, str] | None = None,
        body_text: str | None = None,
        record: bool = True,
    ) -> HopResponse:
        parsed = urllib.parse.urlsplit(url)
        if not parsed.hostname or not parsed.port:
            raise ValueError(f"URL must have explicit host and port: {url}")
        origin = f"{parsed.scheme}://{parsed.hostname}:{parsed.port}"
        path_and_query = parsed.path or "/"
        if parsed.query:
            path_and_query = f"{path_and_query}?{parsed.query}"

        body_bytes = body_text.encode("utf-8") if body_text is not None else None
        req_obj = urllib.request.Request(url, data=body_bytes, method=method)
        self.cookie_jar.add_cookie_header(req_obj)

        send_headers: dict[str, str] = {"Host": f"{parsed.hostname}:{parsed.port}"}
        cookie_hdr = req_obj.get_header("Cookie")
        if cookie_hdr:
            send_headers["Cookie"] = cookie_hdr
        if headers:
            send_headers.update(headers)
        if body_bytes is not None and "Content-Type" not in {k for k in send_headers if k.lower() == "content-type"}:
            send_headers["Content-Type"] = "application/x-www-form-urlencoded"

        t0 = time.perf_counter()
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=10.0)
        try:
            conn.request(method, path_and_query, body=body_bytes, headers=send_headers)
            resp = conn.getresponse()
            resp_bytes = resp.read()
            duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            raw_hdrs = resp.getheaders()
            self.cookie_jar.extract_cookies(_RespAdapter(resp.msg), req_obj)
        finally:
            conn.close()

        resp_text = resp_bytes.decode("utf-8", errors="replace")
        hdrs_lower = {k.lower(): v for k, v in raw_hdrs}
        location = hdrs_lower.get("location")
        json_body = None
        if "application/json" in hdrs_lower.get("content-type", "").lower():
            try:
                json_body = json.loads(resp_text)
            except Exception:
                json_body = None

        decoded_jwt = None
        if isinstance(json_body, dict) and isinstance(json_body.get("id_token"), str):
            decoded_jwt = decode_jwt_unverified(json_body["id_token"])

        if record:
            resp_hdr_summary: dict[str, str] = {}
            for k, v in raw_hdrs:
                lk = k.lower()
                if lk == "set-cookie":
                    continue
                resp_hdr_summary[lk] = v
            self.hops.append({
                "hop_id": len(self.hops) + 1,
                "scenario": scenario,
                "step": step,
                "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "duration_ms": duration_ms,
                "method": method,
                "url": url,
                "origin": origin,
                "cookies_sent": parse_cookie_names_sent(cookie_hdr),
                "request_headers": mask_headers(send_headers),
                "request_body_masked": mask_form_body(body_text),
                "status_code": resp.status,
                "location": location,
                "set_cookies": parse_set_cookie_metadata(raw_hdrs, origin),
                "response_headers": resp_hdr_summary,
                "decoded_jwt": decoded_jwt,
            })

        return HopResponse(
            status_code=resp.status,
            headers=hdrs_lower,
            raw_headers=raw_hdrs,
            body_text=resp_text,
            url=url,
            location=location,
            duration_ms=duration_ms,
            json_body=json_body,
        )

    def follow_redirects(
        self,
        method: str,
        url: str,
        *,
        scenario: str,
        step_prefix: str,
        headers: dict[str, str] | None = None,
        body_text: str | None = None,
        max_hops: int = 10,
        record: bool = True,
    ) -> list[HopResponse]:
        hops: list[HopResponse] = []
        cur_method = method
        cur_url = url
        cur_headers = headers
        cur_body = body_text

        for idx in range(1, max_hops + 1):
            resp = self.request_hop(
                cur_method,
                cur_url,
                scenario=scenario,
                step=f"{step_prefix}_hop{idx}",
                headers=cur_headers,
                body_text=cur_body,
                record=record,
            )
            hops.append(resp)
            if resp.status_code in (301, 302, 303, 307, 308) and resp.location:
                cur_url = urllib.parse.urljoin(cur_url, resp.location)
                if resp.status_code in (301, 302, 303) and cur_method == "POST":
                    cur_method = "GET"
                    cur_body = None
                    cur_headers = None
                else:
                    cur_body = None
                    cur_headers = None
                continue
            break
        return hops
