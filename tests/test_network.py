import asyncio
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from utils.network import NBUSocket, VNETDSocket, open_vnetd_socket


class NetworkTests(unittest.IsolatedAsyncioTestCase):
    async def test_recv_pkt_handles_fragmented_reads(self):
        reader = asyncio.StreamReader()
        sock = NBUSocket("localhost", 1556)
        sock._reader = reader

        async def feed_data():
            for chunk in (b"\x00\x00", b"\x00\x05he", b"llo"):
                reader.feed_data(chunk)
                await asyncio.sleep(0)

        feeder = asyncio.create_task(feed_data())
        self.assertEqual(await sock.recv_pkt(), b"hello")
        await feeder

    async def test_close_is_safe_before_connect(self):
        await NBUSocket("localhost", 1556).close()

    async def test_vnetd_close_delegates_to_underlying_socket(self):
        sock = VNETDSocket("localhost")
        sock.sock = MagicMock()
        sock.sock.close = AsyncMock()
        underlying = sock.sock

        await sock.close()

        underlying.close.assert_awaited_once()
        self.assertIsNone(sock.sock)

    async def test_vnetd_falls_back_and_closes_failed_pbx_connection(self):
        pbx = MagicMock()
        pbx.connect = AsyncMock()
        pbx.handshake = AsyncMock(side_effect=RuntimeError("PBX unavailable"))
        pbx.close = AsyncMock()
        direct = MagicMock()
        direct.connect = AsyncMock()
        direct.handshake = AsyncMock()
        direct.close = AsyncMock()

        with patch("utils.network.VNETDSocket", side_effect=[pbx, direct]):
            result = await open_vnetd_socket("host", timeout=1)

        self.assertIs(result, direct)
        pbx.close.assert_awaited_once()
