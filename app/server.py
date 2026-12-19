from __future__ import annotations

import argparse
import asyncio
import json
import socket
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .config import BIND_HOST, PORT_CANDIDATES
from .main import app


class ASGIHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AegisInfinity/2.1"

    def log_message(self, format: str, *args: object) -> None:
        return

    def _body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            length = 0
        return self.rfile.read(length) if length > 0 else b""

    def _handle(self) -> None:
        body = self._body()
        split = urlsplit(self.path)
        path = unquote(split.path)
        headers = [(key.lower().encode("latin-1"), str(value).encode("latin-1")) for key, value in self.headers.items()]
        scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": self.request_version,
            "method": self.command,
            "scheme": "http",
            "path": path,
            "raw_path": split.path.encode("ascii", "ignore"),
            "query_string": split.query.encode("ascii", "ignore"),
            "root_path": "",
            "headers": headers,
            "client": (self.client_address[0], self.client_address[1]),
            "server": (self.server.server_address[0], self.server.server_address[1]),
        }
        response_started: dict[str, int | list[tuple[bytes, bytes]]] = {}
        response_body = bytearray()

        async def receive() -> dict[str, object]:
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message: dict[str, object]) -> None:
            if message["type"] == "http.response.start":
                response_started["status"] = int(message.get("status", 500))
                response_started["headers"] = list(message.get("headers", []))  # type: ignore[arg-type]
            elif message["type"] == "http.response.body":
                response_body.extend(message.get("body", b""))

        async def run() -> None:
            await app(scope, receive, send)

        try:
            asyncio.run(run())
        except Exception as exc:
            payload = json.dumps({"detail": f"Internal server error: {exc}"}).encode("utf-8")
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        status = int(response_started.get("status", 500))
        headers = list(response_started.get("headers", []))  # type: ignore[arg-type]
        has_length = any(name.lower() == b"content-length" for name, _ in headers)
        self.send_response(status)
        for name, value in headers:
            if name.lower() == b"transfer-encoding":
                continue
            self.send_header(name.decode("latin-1"), value.decode("latin-1"))
        if not has_length:
            self.send_header("Content-Length", str(len(response_body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(bytes(response_body))

    def do_GET(self) -> None:
        self._handle()

    def do_HEAD(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()

    def do_PUT(self) -> None:
        self._handle()

    def do_PATCH(self) -> None:
        self._handle()

    def do_DELETE(self) -> None:
        self._handle()


def port_is_free(port: int, host: str = BIND_HOST) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((host, port))
            return True
        except OSError:
            return False


def choose_port(preferred: int | None = None, host: str = BIND_HOST) -> int:
    if preferred:
        return preferred
    for port in PORT_CANDIDATES:
        if port_is_free(port, host=host):
            return port
    raise RuntimeError("No free local port available in the configured range")


def run_server(port: int | None = None, *, host: str = BIND_HOST, open_browser: bool = True, demo: bool = False) -> int:
    selected = choose_port(port, host=host)
    server = ThreadingHTTPServer((host, selected), ASGIHandler)
    display_host = "127.0.0.1" if host == "0.0.0.0" else host
    url = f"http://{display_host}:{selected}" + ("/?demo=1" if demo else "")
    print(f"AEGIS INFINITY DEFENSE ENTERPRISE listening on {url}", flush=True)
    if open_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AEGIS INFINITY DEFENSE ENTERPRISE locally")
    parser.add_argument("--port", type=int)
    parser.add_argument("--host", default=BIND_HOST)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--demo", action="store_true")
    args = parser.parse_args()
    return run_server(args.port, host=args.host, open_browser=not args.no_browser, demo=args.demo)


if __name__ == "__main__":
    raise SystemExit(main())


