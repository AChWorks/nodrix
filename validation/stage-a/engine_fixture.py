# Synthetic loopback-only independently supervised service for Stage A.
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "15")
        self.end_headers()
        self.wfile.write(b"fixture-service")
    def log_message(self, *_):
        pass

server = HTTPServer(("127.0.0.1", 0), Handler)
path = Path(sys.argv[1])
with path.open("x") as ready:
    ready.write(str(server.server_port))
server.serve_forever()
