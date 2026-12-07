from __future__ import annotations

import http.client
import json
import os
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

NODE_EXE = r"C:\Program Files\nodejs\node.exe"
EDGE_EXE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"


def build_clean_env(overrides: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["HTTP_PROXY"] = ""
    env["HTTPS_PROXY"] = ""
    env["ALL_PROXY"] = ""
    env["http_proxy"] = ""
    env["https_proxy"] = ""
    env["NO_PROXY"] = "127.0.0.1,127.0.0.2,127.0.0.3"
    if overrides:
        env.update(overrides)
    return env


def assert_ports_free(endpoints: list[tuple[str, int]]) -> None:
    for host, port in endpoints:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((host, port))
            except OSError as exc:
                raise RuntimeError(f"Port {host}:{port} is already in use: {exc}") from exc


def find_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def spawn_node_server(
    script_path: Path,
    cwd: Path,
    env_overrides: dict[str, str] | None = None,
    stderr_log_path: Path | None = None,
) -> tuple[subprocess.Popen[bytes], Any]:
    if stderr_log_path is not None:
        stderr_log_path.parent.mkdir(parents=True, exist_ok=True)
        out_fh = open(stderr_log_path, "w", encoding="utf-8", errors="replace", buffering=1)
    else:
        out_fh = open(os.devnull, "w", encoding="utf-8")

    proc = subprocess.Popen(
        [NODE_EXE, str(script_path)],
        cwd=str(cwd),
        env=build_clean_env(env_overrides),
        stdout=out_fh,
        stderr=subprocess.STDOUT,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
    )
    return proc, out_fh


def wait_for_http_ready(
    host: str,
    port: int,
    path: str = "/health",
    proc: subprocess.Popen[bytes] | None = None,
    timeout: float = 15.0,
    log_path: Path | None = None,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_err = "not yet attempted"
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            tail = ""
            if log_path and log_path.exists():
                lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
                tail = "\n".join(lines[-30:])
            raise RuntimeError(
                f"Process exited prematurely with code {proc.returncode} while waiting for {host}:{port}{path}.\n{tail}"
            )
        conn = None
        try:
            conn = http.client.HTTPConnection(host, port, timeout=2.0)
            conn.request("GET", path, headers={"Accept": "application/json"})
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            if resp.status == 200:
                return json.loads(body)
            last_err = f"HTTP {resp.status}: {body[:200]}"
        except Exception as exc:
            last_err = str(exc)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        time.sleep(0.15)
    raise TimeoutError(f"Timed out waiting for http://{host}:{port}{path}: {last_err}")


def terminate_process_tree(proc: subprocess.Popen[bytes] | None, name: str = "process") -> None:
    if proc is None:
        return
    if proc.poll() is None:
        subprocess.run(
            ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
                proc.wait(timeout=3)
            except Exception:
                pass


def verify_ports_released(endpoints: list[tuple[str, int]], timeout: float = 5.0) -> dict[str, bool]:
    deadline = time.monotonic() + timeout
    status: dict[str, bool] = {f"{h}:{p}": False for h, p in endpoints}
    while time.monotonic() < deadline:
        all_free = True
        for host, port in endpoints:
            key = f"{host}:{port}"
            if status[key]:
                continue
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                try:
                    s.bind((host, port))
                    status[key] = True
                except OSError:
                    all_free = False
        if all_free:
            return status
        time.sleep(0.15)
    return status
