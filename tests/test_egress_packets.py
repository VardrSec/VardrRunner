"""Opt-in Linux Engine regression using only local listeners on an internal bridge."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4


def docker(*args):
    result = subprocess.run(["docker", *args], text=True, capture_output=True, timeout=90)
    if result.returncode:
        raise AssertionError(f"Docker fixture {args[0]} failed: {result.stderr}")
    return result.stdout.strip()


def connect(host, port):
    with socket.create_connection((host, port), timeout=0.8):
        pass


def denied(host, port):
    try:
        connect(host, port)
    except OSError:
        return
    raise AssertionError("Protected listener accepted an ordinary socket")


def check_inside(granted):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from unittest.mock import patch
    from urllib.error import URLError
    from urllib.request import urlopen

    import requests

    from vardrrunner import api, egress_bootstrap, egress_context

    job_id = egress_bootstrap.install()
    assert job_id == "fixture-job"
    egress_context.activate(job_id, os.environ["VARDRMAP_URL"])
    assert os.getresgid() == (10001, 10001, 10002)
    connect("allowed", 8040)
    allowed6 = socket.getaddrinfo("allowed", 8041, socket.AF_INET6, socket.SOCK_STREAM)[0][4][0]
    protected6 = socket.getaddrinfo("map", 8041, socket.AF_INET6, socket.SOCK_STREAM)[0][4][0]
    connect(allowed6, 8041)
    denied(protected6, 8041)
    client = api.VardrMapClient(os.environ["VARDRMAP_URL"], "inert-test", retries=0)
    assert client.get("ready") == {"ready": True}
    entered, release = Event(), Event()

    def hold_management_group():
        with egress_context.management_socket():
            entered.set()
            assert release.wait(8)

    with ThreadPoolExecutor(max_workers=1) as pool:
        worker = pool.submit(hold_management_group)
        try:
            assert entered.wait(5)
            denied("map", 8443)
        finally:
            release.set()
        worker.result()
    # The alternate listener presents the same fixture TLS certificate. Only
    # socket policy can reject a new Map connection to this changed DNS answer.
    alternate = socket.getaddrinfo("allowed", 8443, type=socket.SOCK_STREAM)
    fresh = api.VardrMapClient(os.environ["VARDRMAP_URL"], "inert-test", retries=0)
    with patch.object(socket, "getaddrinfo", return_value=alternate):
        try:
            fresh.session.get(f"{fresh.base}/ready", timeout=(0.4, 1))
        except requests.ConnectionError:
            pass
        else:
            raise AssertionError("Management socket reached an unpinned address")
    denied("map", 8443)
    denied("map", 8041)
    denied("map", 8040)
    denied("service", 8041)
    service6 = socket.getaddrinfo("service", 8041, socket.AF_INET6, socket.SOCK_STREAM)[0][4][0]
    denied(service6, 8041)
    (connect if granted else denied)("service", 8040)
    # The same hostname yields a different address for its next connection.
    # Both answers come from the disposable bridge.
    allowed = socket.getaddrinfo("allowed", 8041, type=socket.SOCK_STREAM)
    protected = socket.getaddrinfo("map", 8041, type=socket.SOCK_STREAM)
    with patch.object(socket, "getaddrinfo", side_effect=[allowed, protected]):
        connect("changing.fixture.invalid", 8041)
        denied("changing.fixture.invalid", 8041)
    for host, expect_reply in (("allowed", True), ("map", False)):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
            datagram.settimeout(0.8)
            datagram.connect((host, 8040))
            try:
                datagram.send(b"egress-fixture")
                assert datagram.recv(64) == b"egress-fixture"
            except OSError:
                assert not expect_reply
            else:
                assert expect_reply
    # The child must lose the controller's saved GID across an ordinary exec.
    subprocess.run([sys.executable, "-I", __file__, "child"], check=True, timeout=6)
    try:
        urlopen("http://allowed:8040/redirect", timeout=2)
    except URLError as error:
        assert isinstance(error.reason, OSError)
    else:
        raise AssertionError("Redirect reached the protected Map listener")


def serve():
    import ssl
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    def echo():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
            listener.bind(("0.0.0.0", 8040))
            while True:
                data, peer = listener.recvfrom(64)
                listener.sendto(data, peer)

    threading.Thread(target=echo, daemon=True).start()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "http://map:8041/")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ready":true}')

    class Server(ThreadingHTTPServer):
        address_family = socket.AF_INET6

    for port in (8040, 8041, 8443):
        server = Server(("::", port), Handler)
        if port == 8443:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain("/fixture/server.crt", "/fixture/server.key")
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Event().wait()


class GrantTests(unittest.TestCase):
    def test_job_and_destinations_are_explicit(self):
        from vardrrunner.egress_bootstrap import parse_grant

        item = {"address": "192.0.2.1", "protocol": "tcp", "port": 443}
        for grant in (
            {"job_id": "*", "destinations": [item]},
            {"job_id": "test-job", "destinations": []},
            {"job_id": "test-job", "destinations": [item], "all_jobs": True},
            {"job_id": "test-job", "destinations": [dict(item, host="automatic.invalid")]},
        ):
            with self.subTest(grant=grant), self.assertRaises(ValueError):
                parse_grant(json.dumps(grant).encode())
        parsed = parse_grant(json.dumps({"job_id": "test-job", "destinations": [item]}).encode())
        self.assertEqual(parsed, ("test-job", [("192.0.2.1", "tcp", 443)]))


@unittest.skipUnless(
    os.getenv("VARDR_EGRESS_TEST_IMAGE"), "requires a local Linux fixture image with nftables"
)
class EgressPacketTests(unittest.TestCase):
    def test_job_grants_and_separate_control_traffic(self):
        from datetime import datetime, timedelta, timezone

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        image = os.environ["VARDR_EGRESS_TEST_IMAGE"]
        network = "vardr-egress-test-" + uuid4().hex
        with ExitStack() as cleanup:
            work = Path(cleanup.enter_context(tempfile.TemporaryDirectory()))
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "map")])
            now = datetime.now(timezone.utc)
            cert = (
                x509.CertificateBuilder()
                .subject_name(name)
                .issuer_name(name)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=2))
                .not_valid_after(now + timedelta(hours=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("map")]), False)
                .sign(key, hashes.SHA256())
            )
            (work / "server.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            (work / "server.key").write_bytes(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            # The private temp directory belongs to the host test user. Bind only
            # the two fixture files so the non-root Linux listener can read them.
            for filename in ("server.crt", "server.key"):
                (work / filename).chmod(0o644)
            docker("network", "create", "--internal", "--ipv6", network)
            cleanup.callback(docker, "network", "rm", network)
            script = str(Path(__file__).resolve())
            common = [
                "--pull",
                "never",
                "--network",
                network,
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "-v",
                f"{script}:/test.py:ro",
                "--entrypoint",
                "/usr/local/bin/python",
            ]
            for alias in ("map", "allowed", "service"):
                peer = docker(
                    "run",
                    "-d",
                    *common,
                    "--network-alias",
                    alias,
                    "-v",
                    f"{work / 'server.crt'}:/fixture/server.crt:ro",
                    "-v",
                    f"{work / 'server.key'}:/fixture/server.key:ro",
                    image,
                    "-I",
                    "/test.py",
                    "serve",
                )
                cleanup.callback(docker, "rm", "-f", peer)
                docker(
                    "exec",
                    peer,
                    "python",
                    "-c",
                    "import socket,time\nfor _ in range(50):\n try:\n  socket.create_connection(('localhost',8040),1).close();break\n except OSError: time.sleep(.1)\nelse: raise RuntimeError('listener unavailable')",
                )
                if alias in ("allowed", "service"):
                    peer_ip = docker(
                        "inspect",
                        "--format",
                        "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                        peer,
                    )
                    if alias == "allowed":
                        peer_ip6 = docker(
                            "inspect",
                            "--format",
                            "{{range .NetworkSettings.Networks}}{{.GlobalIPv6Address}}{{end}}",
                            peer,
                        )
                        allowed_ip, allowed_ip6 = peer_ip, peer_ip6
                    else:
                        service_ip = peer_ip
            grant = work / "grant.json"
            for granted in (False, True):
                destinations = [
                    {"address": allowed_ip, "protocol": "tcp", "port": 8040},
                    {"address": allowed_ip6, "protocol": "tcp", "port": 8041},
                    {"address": allowed_ip, "protocol": "udp", "port": 8040},
                ]
                if granted:
                    destinations.append({"address": service_ip, "protocol": "tcp", "port": 8040})
                grant.write_text(
                    json.dumps({"job_id": "fixture-job", "destinations": destinations})
                )
                docker(
                    "run",
                    "--rm",
                    *common,
                    "--user",
                    "0:0",
                    "--add-host",
                    "host.docker.internal:192.0.2.251",
                    "--add-host",
                    "gateway.docker.internal:192.0.2.252",
                    *[
                        part
                        for cap in ("SETGID", "SETUID", "SETPCAP", "NET_ADMIN")
                        for part in ("--cap-add", cap)
                    ],
                    "-e",
                    "VARDRMAP_URL=https://map:8443",
                    "-e",
                    "VARDRRUNNER_ALLOW_PRIVATE_TARGETS=1",
                    "-e",
                    "REQUESTS_CA_BUNDLE=/trust.crt",
                    "-e",
                    "VARDRRUNNER_INFRA_NETWORKS=192.0.2.254",
                    "-v",
                    f"{work / 'server.crt'}:/trust.crt:ro",
                    "-v",
                    f"{grant}:/run/vardr-egress/grant.json:ro",
                    image,
                    "-I",
                    "/test.py",
                    "probe",
                    str(int(granted)),
                )


if __name__ == "__main__":
    if sys.argv[1:] == ["serve"]:
        serve()
    elif sys.argv[1:] == ["child"]:
        assert os.getresgid() == (10001, 10001, 10001)
        denied("map", 8443)
    elif sys.argv[1:2] == ["probe"]:
        check_inside(sys.argv[2] == "1")
    else:
        unittest.main()
