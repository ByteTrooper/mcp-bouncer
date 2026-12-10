#!/usr/bin/env python3
"""The judge's door: a small local page that drives the gateway over stdio.

    python serve_ui.py            ->  http://127.0.0.1:8765/?token=...

The page is served with a token this process prints once. A bare port is not
usable: without the token every request is refused. Nothing here decides
anything: the page only forwards calls to bouncer.py, and the gateway makes the
same decision it would make for any other client.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import secrets
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = pathlib.Path(__file__).resolve().parent
UI = ROOT / "ui.html"


def token_ok(provided: str, expected: str) -> bool:
    """Constant-time compare, and an empty token is never a match."""
    if not provided or not expected:
        return False
    return secrets.compare_digest(provided, expected)


class Gateway:
    """One bouncer.py process, spoken to over stdio, one call at a time."""

    def __init__(self) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, str(ROOT / "bouncer.py")],
            cwd=str(ROOT), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, bufsize=1)
        self.lock = threading.Lock()
        self.next_id = 0
        self._rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "bouncer-ui", "version": "1.0"}})
        self._notify("notifications/initialized", {})

    def _send(self, payload: dict) -> None:
        assert self.proc.stdin
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    def _notify(self, method: str, params: dict) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def _read_result(self, wanted: int) -> dict:
        assert self.proc.stdout
        for _ in range(400):
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("gateway closed the pipe")
            line = line.strip()
            if not line.startswith("{"):
                continue
            message = json.loads(line)
            if message.get("id") != wanted:
                continue
            if "error" in message:
                raise RuntimeError(message["error"].get("message", "gateway error"))
            return message.get("result", {})
        raise RuntimeError("no answer from the gateway")

    def _rpc(self, method: str, params: dict) -> dict:
        self.next_id += 1
        wanted = self.next_id
        self._send({"jsonrpc": "2.0", "id": wanted, "method": method, "params": params})
        return self._read_result(wanted)

    def call(self, tool: str, arguments: dict) -> dict:
        """Call one gateway tool and unwrap its JSON body."""
        with self.lock:
            result = self._rpc("tools/call", {"name": tool, "arguments": arguments})
        body = {}
        for item in result.get("content", []):
            if item.get("type") == "text":
                try:
                    body = json.loads(item["text"])
                except json.JSONDecodeError:
                    body = {"text": item["text"]}
                break
        if result.get("isError"):
            return {"error": body or "gateway error"}
        return body

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


def make_handler(gateway: Gateway, token: str):
    class Handler(BaseHTTPRequestHandler):
        server_version = "bouncer-ui"

        def log_message(self, *args) -> None:   # keep the terminal for the token
            pass

        def _authorised(self) -> bool:
            query = parse_qs(urlparse(self.path).query)
            provided = (self.headers.get("X-Bouncer-Token")
                        or (query.get("token") or [""])[0])
            return token_ok(provided, token)

        def _send(self, code: int, body: bytes, kind: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path in ("/", "/ui.html"):
                if not self._authorised():
                    self._send(403, b"token required\n", "text/plain; charset=utf-8")
                    return
                self._send(200, UI.read_bytes(), "text/html; charset=utf-8")
                return
            if path == "/health":
                self._send(200, b'{"ok":true}', "application/json")
                return
            self._send(404, b"not found\n", "text/plain; charset=utf-8")

        def do_POST(self) -> None:
            if not self._authorised():
                self._send(403, b'{"error":"token required"}', "application/json")
                return
            length = int(self.headers.get("Content-Length") or 0)
            try:
                payload = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._send(400, b'{"error":"bad json"}', "application/json")
                return
            tool = str(payload.get("tool") or "call_tool")
            arguments = payload.get("arguments") or {}
            try:
                answer = gateway.call(tool, arguments)
            except Exception as exc:                      # the page must not die
                answer = {"error": str(exc)}
            self._send(200, json.dumps(answer).encode(), "application/json")

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="Judge-facing page for the bouncer")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--token", default="", help="fixed token (default: random per run)")
    args = parser.parse_args()

    token = args.token or secrets.token_urlsafe(18)
    gateway = Gateway()
    httpd = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(gateway, token))
    print(f"[ui] http://127.0.0.1:{args.port}/?token={token}", flush=True)
    print("[ui] the token is the only way in; without it every request is 403", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        gateway.close()


if __name__ == "__main__":
    main()
