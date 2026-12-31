#!/usr/bin/env python3
"""Lab sink for RFC 10026 parental-agent reports.

HTTP:
  POST /report   store a webhook JSON body
  GET  /reports  JSON list of stored webhook events
  GET  /mail     JSON list of stored SMTP messages
  POST /reset    clear stored events and mail
  GET  /health   200 ok

SMTP (port 2525): accept a single message per connection and store it.
"""

from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

HTTP_PORT = 8080
SMTP_PORT = 2525

_lock = threading.Lock()
_reports: list[dict[str, Any]] = []
_mail: list[dict[str, str]] = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        print("[report-sink] " + (fmt % args), flush=True)

    def _send(self, code: int, body: bytes, content_type: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path in ("/health", "/"):
            self._send(200, b"ok\n", "text/plain")
            return
        if self.path == "/reports":
            with _lock:
                payload = json.dumps(_reports).encode()
            self._send(200, payload)
            return
        if self.path == "/mail":
            with _lock:
                payload = json.dumps(_mail).encode()
            self._send(200, payload)
            return
        self._send(404, b'{"error":"not found"}\n')

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b""
        if self.path == "/reset":
            with _lock:
                _reports.clear()
                _mail.clear()
            self._send(200, b'{"ok":true}\n')
            return
        if self.path != "/report":
            self._send(404, b'{"error":"not found"}\n')
            return
        try:
            event = json.loads(raw.decode() or "{}")
        except json.JSONDecodeError:
            event = {"raw": raw.decode(errors="replace")}
        if not isinstance(event, dict):
            event = {"raw": event}
        with _lock:
            _reports.append(event)
        print("[report-sink] webhook " + json.dumps(event, sort_keys=True), flush=True)
        self._send(200, b'{"ok":true}\n')


def _smtp_loop() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", SMTP_PORT))
    sock.listen(16)
    print(f"[report-sink] SMTP listen 0.0.0.0:{SMTP_PORT}", flush=True)
    while True:
        conn, addr = sock.accept()
        threading.Thread(target=_smtp_session, args=(conn, addr), daemon=True).start()


def _smtp_session(conn: socket.socket, addr: tuple[str, int]) -> None:
    mail_from = ""
    rcpt_to = ""
    data_lines: list[str] = []
    in_data = False
    try:
        conn.sendall(b"220 report-sink ESMTP\r\n")
        buf = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                text = line.decode(errors="replace").rstrip("\r")
                if in_data:
                    if text == ".":
                        body = "\n".join(data_lines)
                        rec = {"from": mail_from, "to": rcpt_to, "data": body, "peer": addr[0]}
                        with _lock:
                            _mail.append(rec)
                        print("[report-sink] smtp " + json.dumps(rec, sort_keys=True), flush=True)
                        conn.sendall(b"250 ok\r\n")
                        in_data = False
                        data_lines = []
                    else:
                        data_lines.append(text[1:] if text.startswith(".") else text)
                    continue
                upper = text.upper()
                if upper.startswith("EHLO") or upper.startswith("HELO"):
                    conn.sendall(b"250 report-sink\r\n")
                elif upper.startswith("MAIL FROM:"):
                    mail_from = text.split(":", 1)[1].strip()
                    conn.sendall(b"250 ok\r\n")
                elif upper.startswith("RCPT TO:"):
                    rcpt_to = text.split(":", 1)[1].strip()
                    conn.sendall(b"250 ok\r\n")
                elif upper == "DATA":
                    in_data = True
                    data_lines = []
                    conn.sendall(b"354 go\r\n")
                elif upper == "QUIT":
                    conn.sendall(b"221 bye\r\n")
                    return
                elif upper == "RSET":
                    mail_from = ""
                    rcpt_to = ""
                    conn.sendall(b"250 ok\r\n")
                else:
                    conn.sendall(b"250 ok\r\n")
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main() -> None:
    threading.Thread(target=_smtp_loop, daemon=True).start()
    httpd = ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), Handler)
    print(f"[report-sink] HTTP listen 0.0.0.0:{HTTP_PORT}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
