import asyncio
import contextlib
import json
import logging

# The target these messages concern travels in the log context, so the socket
# layer names its target without having it passed down
log = logging.getLogger(__name__)

VNETD_PROXY_MAGIC = 0xBADFEED0
VNETD_PROXY_MAX_JSON = 10 * 1024


class NBUSocket:
    """
    Abstract base class for all NetBackup sockets
    """

    def __init__(self, host, port, timeout=5, quiet=False):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.quiet = quiet
        self._reader = self._writer = None

    @property
    def reader(self):
        if not self._reader:
            raise RuntimeError("Socket is not connected")
        return self._reader

    @property
    def writer(self):
        if not self._writer:
            raise RuntimeError("Socket is not connected")
        return self._writer

    async def sendall(self, data):
        if not self.quiet:
            log.debug("Sending %s on port %d", data, self.port)

        async with asyncio.timeout(self.timeout):
            self.writer.write(data)
            await self.writer.drain()

    async def send_pkt(self, payload):
        await self.sendall(len(payload).to_bytes(4, "big") + payload)

    async def recv(self, length=4096):
        async with asyncio.timeout(self.timeout):
            data = await self.reader.read(length)

        if not self.quiet:
            log.debug("Read %s on port %d", data, self.port)
        return data

    async def recv_pkt(self):
        async with asyncio.timeout(self.timeout):
            size = await self.reader.readexactly(4)
        size = int.from_bytes(size, "big")
        async with asyncio.timeout(self.timeout):
            return await self.reader.readexactly(size)

    async def connect(self):
        try:
            async with asyncio.timeout(self.timeout):
                self._reader, self._writer = await asyncio.open_connection(
                    self.host, self.port
                )
        except TimeoutError as exc:
            error = TimeoutError("[Errno 60] Operation timed out")
            log.info("Failed to connect on port %d: %s", self.port, error)
            raise error from exc
        except Exception as e:
            log.info("Failed to connect on port %d: %s", self.port, e)
            raise e

    async def handshake(self):
        pass

    async def close(self):
        if self._writer is None:
            return
        self._writer.close()
        with contextlib.suppress(ConnectionError, OSError):
            await self._writer.wait_closed()
        self._reader = self._writer = None


class PBXSocket(NBUSocket):
    """
    Helper class to communicate with the pbx_exchange process
    """

    def __init__(self, host, port=1556, **kwargs):
        super().__init__(host, port, **kwargs)

    async def handshake(self, extension):
        msg = f"ack=1\nextension={extension}\n\n"
        log.debug(
            "Performing handshake on port %d for extension %s",
            self.port,
            extension,
        )
        await self.sendall(msg.encode())
        if not await self.recv():
            raise RuntimeError(
                f"{extension} not available through pbx_exchange for "
                f"{self.host}:{self.port}"
            )


class VNETDSocket(NBUSocket):
    """
    Helper class to communicate with the vnetd process
    """

    def __init__(self, host, use_pbx=True, **kwargs):
        port = 1556 if use_pbx else 13724
        super().__init__(host, port, **kwargs)
        self.use_pbx = use_pbx
        self.sock = None

    @property
    def writer(self):
        return self.sock.writer

    @property
    def reader(self):
        return self.sock.reader

    async def connect(self):
        # No need to catch errors for logging purposes as it is already handled
        # by the underlying sockets
        if self.use_pbx:
            log.debug(
                "Attempting to connect to vnetd through pbx_exchange on port %d",
                self.port,
            )
            self.sock = PBXSocket(self.host, timeout=self.timeout, quiet=True)
            await self.sock.connect()
            await self.sock.handshake("vnetd")
        else:
            log.debug(
                "Attempting to connect directly to vnetd on port %d",
                self.port,
            )
            self.sock = NBUSocket(
                self.host, self.port, timeout=self.timeout, quiet=True
            )
            await self.sock.connect()
            await self.sock.handshake()

    async def close(self):
        if self.sock is None:
            return
        sock = self.sock
        self.sock = None
        await sock.close()

    async def handshake(self):
        # Perform vnetd version handshake
        await self.sendall(b"4\x00")
        ver = await self.recv()
        await self.sendall(ver)

    async def read_value(self) -> bytes:
        """
        Read one NUL-terminated value

        An empty read means the peer closed the connection, so the value is
        truncated. That has to be raised rather than returned as empty bytes:
        at EOF a read comes back instantly without yielding to the event loop,
        so every loop waiting on a value here — this one, and the domain and
        network lists of get_security_info, which only stop on a NUL — would
        spin forever, past any timeout and beyond cancellation.
        """
        data = b""
        while not data.endswith(b"\x00"):
            chunk = await self.sock.recv(1)
            if not chunk:
                raise ConnectionError(
                    f"{self.host}:{self.port} closed the connection "
                    + ("mid-value" if data else "without answering")
                )
            data += chunk
        log.debug("Read %s on port %d", data, self.port)
        return data

    async def read_string(self) -> str:
        val = await self.read_value()
        return val.rstrip(b"\x00").decode()

    async def read_int(self) -> int:
        try:
            return int(await self.read_string())
        except ValueError:
            return None

    async def get_version(self) -> str:
        log.debug(
            "Sending VN_VERSION_GET to vnetd on port %d",
            self.port,
        )
        await self.sendall(b"8\x00")
        version = await self.read_string()
        await self.read_value()
        return version

    async def get_security_info(self) -> dict:
        log.debug(
            "Sending VN_REQUEST_GET_SECURITY_INFO to vnetd on port %d",
            self.port,
        )
        await self.sendall(b"9\x00")
        ret_code = await self.read_value()

        out = {}
        if ret_code != b"0\x00":
            log.debug(
                "Got unexpected response from vnetd on port %d: %s",
                self.port,
                ret_code,
            )
            return out

        # Send this first so we get the "raw" ports from bp.conf instead of the
        # "resolved" one (most of the time the raw ones are "0" for "default")
        # We do this so the result is as close to the original bp.conf as
        # possible
        await self.sendall(b"ni_ess_available\x00")

        # See https://www.veritas.com/content/support/en_US/doc/18716246-126559472-0/v40574999-126559472
        await self.sendall(b"ni_use_vxss\x00")
        out["USE_VXSS"] = await self.read_int()

        # See https://www.veritas.com/content/support/en_US/doc/18716246-126559472-0/v101111836-126559472
        await self.sendall(b"ni_use_at\x00")
        out["USE_AUTHENTICATION"] = await self.read_int()

        # See https://www.veritas.com/content/support/en_US/doc/18716246-126559472-0/v40554370-126559472
        await self.sendall(b"ni_authorization_service\x00")
        out["AUTHORIZATION_SERVICE"] = {
            "host": await self.read_string(),
            "port": await self.read_int(),
        }

        # See https://www.veritas.com/content/support/en_US/doc/18716246-126559472-0/v40491531-126559472
        await self.sendall(b"ni_authentication_domains\x00")
        _ = await self.recv(1)
        domains = []
        while True:
            broker = await self.read_value()
            if broker == b"\x00":
                break
            domains.append(
                {
                    "broker": broker.rstrip(b"\x00").decode(),
                    "port": await self.read_int(),
                    "domain": await self.read_string(),
                    "comment": await self.read_string(),
                    "mechanism": await self.read_int(),
                }
            )
        out["AUTHENTICATION_DOMAIN"] = domains

        # See https://www.veritas.com/content/support/en_US/doc/18716246-126559472-0/v40575005-126559472
        await self.sendall(b"ni_vxss_networks\x00")
        networks = []
        while True:
            host = await self.read_value()
            if host == b"\x00":
                break
            networks.append(
                {
                    "network": host.rstrip(b"\x00").decode(),
                    "use_vxss": await self.read_int(),
                }
            )
        out["VXSS_NETWORK"] = networks

        return out

    async def get_primary_server(self) -> str:
        log.debug(
            "Sending VN_REQUEST_MASTER_NAME to vnetd on port %d",
            self.port,
        )
        await self.sendall(b"14\x00")
        server = await self.read_string()
        await self.read_value()
        return server


async def open_vnetd_socket(host, timeout=5):
    """Connect and handshake through PBX, falling back to the direct port."""
    last_error = None
    for use_pbx in (True, False):
        sock = VNETDSocket(host, use_pbx=use_pbx, timeout=timeout)
        try:
            await sock.connect()
            await sock.handshake()
            return sock
        except (ConnectionError, OSError, RuntimeError, TimeoutError) as exc:
            last_error = exc
            await sock.close()
    raise last_error


async def get_vnetd_secure_metadata(host, timeout=5):
    """Read the proxy metadata sent before vnetd peer authentication."""
    sock = PBXSocket(host, timeout=timeout, quiet=True)
    try:
        await sock.connect()
        try:
            await sock.handshake("vnetd-auth-only")
        except RuntimeError as exc:
            raise ConnectionError("vnetd-auth-only is not available") from exc
        await sock.sendall(b"4\x00")

        try:
            async with asyncio.timeout(timeout):
                header = await sock.reader.readexactly(8)
        except asyncio.IncompleteReadError as exc:
            raise ConnectionError(
                "vnetd-auth-only closed without secure metadata"
            ) from exc
        magic = int.from_bytes(header[:4], "big")
        size = int.from_bytes(header[4:], "big")
        if magic != VNETD_PROXY_MAGIC:
            raise RuntimeError(f"unexpected vnetd proxy magic 0x{magic:08x}")
        if size > VNETD_PROXY_MAX_JSON:
            raise RuntimeError(f"vnetd proxy JSON is too large: {size} bytes")

        try:
            async with asyncio.timeout(timeout):
                payload = await sock.reader.readexactly(size)
        except asyncio.IncompleteReadError as exc:
            raise ConnectionError(
                "vnetd-auth-only closed during secure metadata"
            ) from exc
        try:
            return json.loads(payload)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("invalid vnetd proxy JSON") from exc
    finally:
        await sock.close()
