"""The "existing app" of check.py: HTTP/1.1 with a Content-Length, on a loopback port."""

import http.server
import threading
import time

DATA = bytes(range(256)) * 20480  # 5 MiB
TOGETHER = threading.Barrier(8, timeout=20)


class App(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/data":
            self.reply(DATA)
        elif self.path == "/together":
            TOGETHER.wait()
            self.reply(b"together")
        elif self.path == "/slow":
            # A length that is promised and not met for a long time.
            self.send_response(200)
            self.send_header("Content-Length", str(len(DATA)))
            self.end_headers()
            for start in range(0, len(DATA), 65536):
                self.wfile.write(DATA[start : start + 65536])
                time.sleep(0.2)
        else:
            self.reply(b"hello from the app")

    def do_POST(self):
        self.reply(self.rfile.read(int(self.headers["Content-Length"])))

    def reply(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Server(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass  # a cut connection is part of the check
