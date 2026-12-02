"""Loopback-only synthetic subscription, VLESS server and HTTPS targets."""
import hashlib
import json
import signal
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

FIXTURE = Path("/fixture")
TEST_IP = "11.0.0.2"
NODE = "node.fixture.invalid"
ID = "00000000-0000-4000-8000-000000000007"
CERTIFICATE = FIXTURE / "cert.pem"
CERTIFICATE_PIN = hashlib.sha256(ssl.PEM_cert_to_DER_cert(CERTIFICATE.read_text())).hexdigest()


class HTTPS(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/subscription":
            body = (f"vless://{ID}@{NODE}:19081?security=tls&type=raw&sni={NODE}"
                    f"&pcs={CERTIFICATE_PIN}#Synthetic\n").encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            unavailable = self.path == "/control" and (FIXTURE / "control-unavailable").exists()
            self.send_response(503 if unavailable else 204)
            self.end_headers()

    def log_message(self, *_):
        pass


def main():
    # The isolated guest can recreate /etc/hosts on each cold boot.
    hosts = Path("/etc/hosts")
    lines = [line for line in hosts.read_text().splitlines() if NODE not in line.split()[1:]]
    hosts.write_text("\n".join(lines + [f"{TEST_IP} {NODE}"]) + "\n")
    config = FIXTURE / "xray.json"
    config.write_text(json.dumps({
        "log": {"loglevel": "none"},
        "inbounds": [{
            "listen": TEST_IP, "port": 19081, "protocol": "vless",
            "settings": {"decryption": "none", "clients": [{"id": ID}]},
            "streamSettings": {
                "network": "raw", "security": "tls",
                "tlsSettings": {"certificates": [{
                    "certificateFile": str(CERTIFICATE), "keyFile": str(FIXTURE / "key.pem"),
                }]},
            },
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [
            {"action": "allow", "network": "tcp", "ip": [TEST_IP + "/32"]}, {"action": "block"},
        ]}}],
    }))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(CERTIFICATE, FIXTURE / "key.pem")
    with ThreadingHTTPServer((TEST_IP, 19080), HTTPS) as server:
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
