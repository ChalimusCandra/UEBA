#!/usr/bin/env python3
"""
HTTP Sink Receiver ringan untuk Skenario D (Linux & Windows) pada Kali Linux.
Zero external dependency (stdlib only). Tidak menyimpan payload ke disk agar aman.

Penggunaan di Kali Linux:
    python3 kali_sink.py
    python3 kali_sink.py --host 0.0.0.0 --port 8888
"""

import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer


class SinkHandler(BaseHTTPRequestHandler):
    def _drain_and_reply(self, method: str) -> None:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = max(0, int(raw_len))
        except ValueError:
            length = 0
        if length > 0:
            remaining = length
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    break
                remaining -= len(chunk)
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        print(
            f"[SINK {ts}] {method} {self.path} ({length} bytes) dari {self.client_address[0]}",
            flush=True,
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"OK")

    def do_POST(self) -> None:
        self._drain_and_reply("POST")

    def do_PUT(self) -> None:
        self._drain_and_reply("PUT")

    def do_GET(self) -> None:
        if self.path.rstrip("/") in {"", "/health"}:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"SINK READY\n")
            return
        self._drain_and_reply("GET")

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


def main() -> int:
    parser = argparse.ArgumentParser(description="HTTP Sink Receiver Skenario D (UEBA Sentinel v3.0)")
    parser.add_argument("--host", default="0.0.0.0", help="Alamat bind listener (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8888, help="Port listener (default: 8888)")
    args = parser.parse_args()

    server = HTTPServer((args.host, args.port), SinkHandler)
    print(f"[READY] Kali HTTP Sink aktif di http://{args.host}:{args.port} (menerima /sync, /upload, dll.)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[STOP] Kali HTTP Sink dihentikan.", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
