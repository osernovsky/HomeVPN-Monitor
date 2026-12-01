"""Loopback-only synthetic subscription, VLESS server and HTTPS targets."""
import json
import signal
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

FIXTURE = Path("/fixture")
ID = "00000000-0000-4000-8000-000000000007"


class HTTPS(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/subscription":
            body = f"vless://{ID}@127.0.0.1:19081?security=none&type=raw#Synthetic\n".encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(204)
            self.end_headers()

    def log_message(self, *_):
        pass


def main():
    config = FIXTURE / "xray.json"
    config.write_text(json.dumps({
        "log": {"loglevel": "none"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": 19081, "protocol": "vless",
            "settings": {"decryption": "none", "clients": [{"id": ID}]},
            "streamSettings": {"network": "raw", "security": "none"},
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [
            {"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"]}, {"action": "block"},
        ]}}],
    }))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(FIXTURE / "cert.pem", FIXTURE / "key.pem")
    with ThreadingHTTPServer(("127.0.0.1", 19080), HTTPS) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        ray = subprocess.Popen([FIXTURE / "xray", "run", "-config", config])
        try:
            server.serve_forever()
        finally:
            ray.terminate()
            ray.wait(timeout=5)


def stop(*_):
    raise SystemExit


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop)
    main()
