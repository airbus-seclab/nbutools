"""
The REST gateway only answers a request that addresses it as its certificate
does, which is what made probing by IP come back empty. The server below
reproduces that: it refuses anything else with a 400, like NetBackup's.
"""

import json
import logging
import pathlib
import ssl
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import aiohttp

from GetConfigInfos.api import GetApiInfo, PinnedResolver
from GetConfigInfos.common import NbuComponentType, ScanState
from utils.tls import certificate_names, server_names

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
CERT_NAME = "nbu-primary.example.test"

PAYLOADS = {
    "/netbackup/security/serverinfo": {
        "serverName": CERT_NAME,
        "masterHostId": "abc-123",
        "nbuVersion": "10.4",
        "ssoEnabled": False,
    },
    "/netbackup/security/properties": {
        "allowInsecureBackLevelHost": False,
        "certificateAutoDeployLevel": 0,
    },
    "/netbackup/security/servertime": {"serverTime": 1700000000},
}

# The endpoint names, as the scan asks for them
PAYLOADS_BY_NAME = {path.rsplit("/", 1)[-1]: body for path, body in PAYLOADS.items()}


class PrimaryRole:
    """Stands in for the PBX scan, reporting the target as a primary server."""

    state = ScanState.SUCCESS

    def guess_role(self):
        return NbuComponentType.PRIMARY


class Gateway(BaseHTTPRequestHandler):
    accepted = (CERT_NAME,)
    protocol_version = "HTTP/1.1"
    seen_hosts: list[str] = []
    connections = 0

    # Watching requests overlap is how the endpoints are shown to be fetched
    # together rather than one after another
    in_flight = 0
    max_in_flight = 0
    counter = threading.Lock()

    # Per endpoint, the delays to serve in order, so a gateway can be made
    # slow on its first answer and quick afterwards
    delays: dict = {}

    def setup(self):
        type(self).connections += 1
        super().setup()

    def do_GET(self):
        host = self.headers.get("Host", "")
        # Strip the port, as a name-based virtual host would
        name = host.rsplit(":", 1)[0].strip("[]")
        type(self).seen_hosts.append(name)

        if name not in self.accepted:
            self.send_error(400, "Bad Request")
            return

        body = PAYLOADS.get(self.path)
        if body is None:
            self.send_error(404, "Not Found")
            return

        endpoint = self.path.rsplit("/", 1)[-1]
        with Gateway.counter:
            Gateway.in_flight += 1
            Gateway.max_in_flight = max(Gateway.max_in_flight, Gateway.in_flight)
            queued = Gateway.delays.get(endpoint) or []
            # Long enough that concurrent requests are still in flight together
            delay = queued.pop(0) if queued else 0.1
        time.sleep(delay)
        with Gateway.counter:
            Gateway.in_flight -= 1

        encoded = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, *args):
        pass


class GatewayTestCase(unittest.IsolatedAsyncioTestCase):
    """Runs the fake gateway on loopback for the duration of each test."""

    def setUp(self):
        Gateway.seen_hosts = []
        Gateway.connections = 0
        Gateway.in_flight = 0
        Gateway.max_in_flight = 0
        Gateway.delays = {}
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(FIXTURES / "cert.pem", FIXTURES / "key.pem")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Gateway)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def scanner(self, host="127.0.0.1", nb_threads=1):
        # nb_threads sizes the scanner's semaphore, so it caps how many
        # endpoint requests can be in flight at once
        scanner = GetApiInfo(host, nb_threads=nb_threads, timeout=5)
        # The fixture cannot listen on 1556 without privileges
        scanner.api_port = self.port
        # This scan only runs against a primary server
        scanner.scanners = [PrimaryRole(), scanner]
        return scanner


class CertificateNameDiscoveryTests(GatewayTestCase):
    async def test_the_name_comes_from_the_certificate(self):
        self.assertEqual(
            await server_names("127.0.0.1", self.port, 5),
            [CERT_NAME, "nbu-alt.example.test"],
        )

    async def test_probing_by_ip_alone_is_refused(self):
        # What the scan used to do, and why it came back empty
        scanner = self.scanner()
        scanner._candidate_hosts = lambda: _just(["127.0.0.1"])

        await scanner.run()

        self.assertEqual(scanner.api_info["security"], {})
        self.assertEqual(set(Gateway.seen_hosts), {"127.0.0.1"})

    async def test_scan_recovers_by_addressing_the_certificate_name(self):
        scanner = self.scanner()

        await scanner.run()

        self.assertEqual(scanner.api_host, CERT_NAME)
        info = scanner.api_info["security"]
        self.assertEqual(info["serverinfo"]["nbuVersion"], "10.4")
        self.assertEqual(info["properties"]["certificateAutoDeployLevel"], 0)
        # It had to ask under the certificate's name to be answered
        self.assertIn(CERT_NAME, Gateway.seen_hosts)

    async def test_report_states_the_name_it_was_reached_by(self):
        scanner = self.scanner()

        await scanner.run()

        line = next(
            line for line in scanner.text().splitlines() if "reached as" in line
        )
        self.assertTrue(line.strip().endswith(CERT_NAME), line)
        self.assertEqual(scanner.json()["api"]["reached-as"], CERT_NAME)

    async def test_nothing_is_requested_when_the_certificate_yields_no_name(self):
        """
        Where the handshake gives no usable name, every Host would be turned
        away. Asking anyway costs a timeout per endpoint round for nothing.
        """
        scanner = self.scanner()

        with patch("GetConfigInfos.api.server_names", return_value=[]):
            await scanner.run()

        self.assertEqual(Gateway.seen_hosts, [])
        self.assertEqual(scanner.api_info["security"], {})

    async def test_a_name_target_is_not_relabelled(self):
        # Asked by a name the gateway accepts, nothing else is needed
        scanner = self.scanner(host=CERT_NAME)
        # That name does not resolve here, so the session is pinned to
        # loopback directly. Stubbing _target_address instead would also
        # make the scanner treat the target as an address and go looking
        # for certificate names, which is not what this test is about.
        scanner._session = lambda: aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(
                resolver=PinnedResolver("127.0.0.1"), ssl=False
            )
        )

        await scanner.run()

        self.assertEqual(scanner.api_host, CERT_NAME)
        self.assertNotIn("reached as", scanner.text())


class EndpointConcurrencyTests(GatewayTestCase):
    async def test_the_endpoints_are_fetched_together(self):
        """
        One after another, a gateway that never answers costs three timeouts
        instead of one, and that lands on the time before the first result.
        """
        scanner = self.scanner(nb_threads=3)

        await scanner.run()

        self.assertEqual(len(Gateway.seen_hosts), 3)
        self.assertGreater(Gateway.max_in_flight, 1)

    async def test_jobs_still_caps_how_many_run_at_once(self):
        # -j 1 serializes them anyway, which is the dial to reach for when a
        # tunnel cannot take the concurrency
        scanner = self.scanner(nb_threads=1)

        await scanner.run()

        self.assertEqual(Gateway.max_in_flight, 1)

    async def test_all_three_endpoints_are_reported(self):
        scanner = self.scanner()

        await scanner.run()

        self.assertEqual(
            set(scanner.api_info["security"]),
            {"properties", "servertime", "serverinfo"},
        )


class SlowEndpointTests(GatewayTestCase):
    """
    A primary server's /security/serverinfo answers from its configuration
    database, where properties and servertime are local and static. Measured
    against a real primary, a PBX extension sweep takes serverinfo from 0.2s
    to 18.7s for one call, then it settles back. The API scan always runs
    straight after that sweep, since it waits on it to learn the role, so the
    default timeout is crossed every time.
    """

    async def test_an_endpoint_that_was_merely_slow_is_asked_again(self):
        Gateway.delays = {"serverinfo": [1.0]}
        scanner = self.scanner(nb_threads=3)
        scanner.timeout = 0.3

        await scanner.run()

        security = scanner.api_info["security"]
        self.assertEqual(security["serverinfo"].get("nbuVersion"), "10.4", security)
        self.assertEqual(security["properties"].get("certificateAutoDeployLevel"), 0)

    async def test_a_gateway_answering_nothing_is_not_asked_twice(self):
        """
        Every endpoint timing out means the gateway is not answering at all,
        and retrying would add a timeout to the wait before the first result.
        """
        Gateway.delays = {name: [1.0] for name in PAYLOADS_BY_NAME}
        scanner = self.scanner(nb_threads=3)
        scanner.timeout = 0.3
        # One candidate name, so the count below is not the candidate loop
        scanner._candidate_hosts = lambda: _just([CERT_NAME])

        await scanner.run()

        self.assertEqual(scanner.api_info["security"], {})
        self.assertEqual(len(Gateway.seen_hosts), len(PAYLOADS_BY_NAME))

    async def test_a_slow_gateway_is_reported_without_a_warning(self):
        scanner = self.scanner()
        scanner.timeout = 0.001

        with self.assertNoLogs(level=logging.WARNING):
            await scanner.run()

        self.assertEqual(scanner.api_info["security"], {})


class ReportedVersionTests(unittest.TestCase):
    def test_the_api_prefix_is_not_repeated_in_the_report(self):
        # The section sits under a header that already says NetBackup
        scanner = GetApiInfo("10.0.0.1")
        scanner.api_info = {
            "security": {"serverinfo": {"nbuVersion": "NetBackup_11.1.0.2"}}
        }

        line = next(
            line for line in scanner._text().splitlines() if "netbackup version" in line
        )

        self.assertIn("11.1.0.2", line)
        self.assertNotIn("NetBackup_", line)


class ApiUrlTests(unittest.TestCase):
    def test_ipv4_target(self):
        scanner = GetApiInfo("10.0.0.1")

        self.assertEqual(scanner._api_url(), "https://10.0.0.1:1556/netbackup")

    def test_ipv6_target_is_bracketed(self):
        scanner = GetApiInfo("2001:db8::5")

        self.assertEqual(scanner._api_url(), "https://[2001:db8::5]:1556/netbackup")

    def test_name_target_is_left_alone(self):
        scanner = GetApiInfo("primary.example")

        self.assertEqual(scanner._api_url(), "https://primary.example:1556/netbackup")


class CandidateHostTests(unittest.IsolatedAsyncioTestCase):
    async def test_a_name_target_is_not_probed_for_a_certificate(self):
        # Nothing to pin and nothing to discover: the name is already usable
        scanner = GetApiInfo("primary.example")

        self.assertEqual(await scanner._candidate_hosts(), ["primary.example"])

    async def test_an_ip_target_only_tries_names_from_the_certificate(self):
        """
        The gateway turns away any Host its certificate does not cover, so
        asking by the bare address cannot be answered. Trying it anyway is a
        round of requests that costs a full timeout to learn nothing.
        """
        scanner = GetApiInfo("10.0.0.1")
        with patch(
            "GetConfigInfos.api.server_names",
            return_value=["a.example", "b.example"],
        ):
            self.assertEqual(
                await scanner._candidate_hosts(),
                ["a.example", "b.example"],
            )

    async def test_an_address_the_certificate_covers_is_still_tried(self):
        # A certificate may carry the address itself as an IP SAN, and then
        # asking by the address does match it
        scanner = GetApiInfo("10.0.0.1")
        with patch("GetConfigInfos.api.server_names", return_value=["10.0.0.1"]):
            self.assertEqual(await scanner._candidate_hosts(), ["10.0.0.1"])

    async def test_an_ip_target_with_no_certificate_names_has_nothing_to_try(self):
        # No TLS on the port, or no usable name in the certificate: there is
        # no Host the gateway would accept
        scanner = GetApiInfo("10.0.0.1")
        with patch("GetConfigInfos.api.server_names", return_value=[]):
            self.assertEqual(await scanner._candidate_hosts(), [])


class CertificateParsingTests(unittest.TestCase):
    def test_names_are_read_from_the_fixture_certificate(self):
        der = ssl.PEM_cert_to_DER_cert((FIXTURES / "cert.pem").read_text())

        self.assertEqual(certificate_names(der), [CERT_NAME, "nbu-alt.example.test"])

    def test_a_certificate_without_names_yields_nothing(self):
        self.assertEqual(certificate_names(b"not a certificate"), [])

    def test_truncated_der_yields_nothing(self):
        der = ssl.PEM_cert_to_DER_cert((FIXTURES / "cert.pem").read_text())
        start = der.find(bytes.fromhex("0603551d11"))

        self.assertEqual(certificate_names(der[: start + 6]), [])


async def _just(value):
    return value


if __name__ == "__main__":
    unittest.main()
