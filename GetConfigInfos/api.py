import asyncio
import ipaddress
import json
import socket

import aiohttp

from utils.tls import server_names

from . import output
from .common import NbuComponentType, format_nbu_version
from .generic import ScanBaseClass

API_PORT = 1556

# How much longer one more ask may take when the gateway has already proved it
# answers. A primary's /security/serverinfo replies from its configuration
# database, where properties and servertime are local and static: measured
# against a real primary, a PBX extension sweep took it from 0.2s to 18.7s for
# a single call before it settled back. The API scan always runs straight
# after that sweep, since it waits on it to learn the target's role.
SLOW_RETRY_FACTOR = 3


class PinnedResolver(aiohttp.abc.AbstractResolver):
    """
    Resolve every name to one known address

    The gateway has to be addressed by a name its certificate covers, but
    that name is only useful if it still reaches the host we are scanning.
    Pinning it keeps the scan working where the name does not resolve at
    all, which is the normal case when probing through a tunnel.
    """

    def __init__(self, address: str):
        self._address = address
        self._family = (
            socket.AF_INET6
            if ipaddress.ip_address(address).version == 6
            else socket.AF_INET
        )

    async def resolve(
        self, host: str, port: int = 0, family: int = socket.AF_INET
    ) -> list[aiohttp.abc.ResolveResult]:
        return [
            {
                "hostname": host,
                "host": self._address,
                "port": port,
                "family": self._family,
                "proto": socket.IPPROTO_TCP,
                "flags": 0,
            }
        ]

    async def close(self) -> None:
        pass


class GetApiInfo(ScanBaseClass):
    # This scan should only run if the target is a primary server
    _SCANNABLE_COMPONENTS = {NbuComponentType.PRIMARY}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.api_info = {}
        # Port the gateway listens on, kept in one place so the certificate
        # handshake and the requests can never disagree
        self.api_port = API_PORT
        # Name the gateway was reached by, for the report
        self.api_host = None

    def name(self):
        """
        Full name of this scan
        """
        return "NETBACKUP_API"

    def gloss(self):
        return "REST endpoints"

    def _api_url(self, host: str | None = None) -> str:
        host = host or self.host
        # A bare IPv6 address has to be bracketed to make a valid URL
        try:
            if ipaddress.ip_address(host).version == 6:
                host = f"[{host}]"
        except ValueError:
            pass
        return f"https://{host}:{self.api_port}/netbackup"

    def _target_address(self) -> str | None:
        """
        The target as a bare IP address, or None when it is a name
        """
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return None
        return self.host

    async def _candidate_hosts(self) -> list[str]:
        """
        Names worth trying against the gateway, best first

        The gateway turns away any request whose Host its certificate does
        not cover. So for a target given as an address, the names on the
        certificate are not merely the best candidates, they are the only
        ones that can be answered -- the address itself among them when the
        certificate carries it as an IP SAN. Asking by an address the
        certificate does not name is a round of requests known in advance to
        be refused, and it costs a full timeout to learn nothing.

        A target given as a name needs none of this: it is already the Host
        the caller means, and on a gateway that does not check it works too.
        """
        if not self._target_address():
            return [self.host]

        names = await server_names(self.host, self.api_port, self.timeout)

        # Keep the certificate's order while dropping repeats
        return list(dict.fromkeys(names))

    def _session(self) -> aiohttp.ClientSession:
        """
        A session whose names all resolve to the target, when it is an IP
        """
        address = self._target_address()
        connector = (
            aiohttp.TCPConnector(resolver=PinnedResolver(address), ssl=False)
            if address
            else None
        )
        return aiohttp.ClientSession(connector=connector)

    async def _fetch_data(self, client, url, budget=None) -> str:
        budget = self.timeout if budget is None else budget
        async with self._semaphore:
            try:
                self.log.debug("Attempting to fetch information from API at %s", url)
                timeout = aiohttp.ClientTimeout(total=budget)
                async with client.get(url, ssl=False, timeout=timeout) as res:
                    res.raise_for_status()
                    data = await res.text()
                    self.log.debug("Got response from %s: %s", url, data)
                    return data
            except TimeoutError:
                # Same family as a refused request: an expected probe outcome.
                # The timeout is named so a host that is simply slow through a
                # tunnel can be retried with a longer -t.
                self.log.info(
                    "No answer from %s within %gs",
                    url,
                    budget,
                )
                return ""
            except aiohttp.ClientError as e:
                # A pre-auth endpoint refusing the request is an expected
                # probe outcome, not something the user has to act on
                self.log.info("Failed to get API info from %s: %s", url, e)
                return ""

    async def _fetch_json(self, client, url, budget=None) -> dict:
        data = await self._fetch_data(client, url, budget)
        if not data:
            return {}

        try:
            return json.loads(data)
        except json.decoder.JSONDecodeError as e:
            self.log.warning("Failed to parse API data from %s: %s", url, e)
            return {}

    async def _get_api_info(self) -> dict:
        """
        See https://sort.veritas.com/public/documents/nbu/10.1/windowsandunix/productguides/html/gateway
        """
        base_url = self._api_url()
        async with aiohttp.ClientSession() as client:
            results = await asyncio.gather(
                self._fetch_data(client, f"{base_url}/tokenkey"),
                # self._fetch_data(client, f"{base_url}/ping"),
            )
        return {
            "jwt-key": results.pop(0),
            # "ping": results.pop(0).decode("utf-8"),
        }

    async def _get_security_info(self, client, host) -> dict:
        """
        See https://sort.veritas.com/public/documents/nbu/10.1/windowsandunix/productguides/html/security
        """
        base_url = f"{self._api_url(host)}/security"

        # Fetched together: one endpoint that never answers then costs one
        # timeout rather than three, and that cost lands squarely on the time
        # before the first target's results appear.
        endpoints = ("properties", "servertime", "serverinfo")
        results = await asyncio.gather(
            *(self._fetch_json(client, f"{base_url}/{name}") for name in endpoints)
        )
        security = dict(zip(endpoints, results, strict=True))

        # Any answer at all proves the gateway is reachable and willing, so
        # whatever stayed empty was slow rather than absent and is worth one
        # more ask with a longer budget. Nothing answering means the opposite,
        # and asking again would only add a timeout to the wait before the
        # first result.
        empty = [name for name, value in security.items() if not value]
        if empty and len(empty) < len(endpoints):
            budget = self.timeout * SLOW_RETRY_FACTOR
            for name in empty:
                self.log.info("Asking %s again, allowing %gs", name, budget)
                security[name] = await self._fetch_json(
                    client, f"{base_url}/{name}", budget
                )

        return security

    async def _run(self):
        """
        Attempt to connect to the Primary Server API and obtain information

        Each candidate name is tried until one is answered, since the gateway
        turns away a request that does not address it as its certificate
        does.
        """
        # Reset gathered info
        self.api_info = {}
        self.api_host = None

        candidates = await self._candidate_hosts()
        async with self._session() as client:
            for host in candidates:
                security = await self._get_security_info(client, host)
                if any(security.values()):
                    self.api_host = host
                    self.api_info["security"] = security
                    return

                self.log.info(
                    "Answered nothing when addressed as %s",
                    host,
                )

        # Nothing answered: keep the shape so the report stays consistent
        self.api_info["security"] = {}

    def _text(self) -> str:
        """
        Get a textual representation of the results
        """
        rows = []

        # Worth stating when the gateway only answered under another name
        if self.api_host and self.api_host != self.host:
            rows.append(("reached as", output.style(self.api_host, "bold")))

        security_info = self.api_info.get("security", {})
        server_info = security_info.get("serverinfo")
        if server_info:
            # Extract most important information from the whole dict
            for label, key in (
                ("server name", "serverName"),
                ("host id", "masterHostId"),
                ("netbackup version", "nbuVersion"),
                ("sso enabled", "ssoEnabled"),
            ):
                raw = str(server_info.get(key, "Unknown"))
                if key == "nbuVersion":
                    # The API answers "NetBackup_11.1.0.2", and this section
                    # sits under a header that already says NetBackup
                    raw = format_nbu_version(raw)
                rows.append((label, output.value(raw)))

        security_properties = security_info.get("properties")
        if security_properties:
            # Extract most important information from the whole dict
            # First, whether TLS is used
            allow_insecure = security_properties.get("allowInsecureBackLevelHost")
            if allow_insecure is not None:
                state = "Disabled" if allow_insecure else "Enabled"
                styles = ("red",) if allow_insecure else ("green",)
                rows.append(("secure communications", output.style(state, *styles)))

            # Second, how certificates are deployed
            cert_deploy_level = security_properties.get("certificateAutoDeployLevel")
            if cert_deploy_level is not None:
                state = {0: "Very high", 1: "High", 2: "Medium"}.get(
                    cert_deploy_level, "Unknown"
                )
                rows.append(("certificate auto-deployment", output.value(state)))

        return output.fields(rows)

    def _json(self) -> dict:
        """
        Get a dictionary representation of the results
        """
        return {
            "api": self.api_info | {"reached-as": self.api_host},
        }
