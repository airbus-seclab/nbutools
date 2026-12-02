import asyncio
import json
import unittest
from unittest.mock import AsyncMock, patch

from GetConfigInfos.secure_vnetd import GetSecureVnetdInfo
from utils.network import VNETD_PROXY_MAGIC, get_vnetd_secure_metadata

METADATA = {
    "remote_proxy_info": {
        "issuers_included": [{"domain_id": "domain-id", "ca_usage": "NBCA"}],
        "pid": 10,
        "proxy_version": 1,
    },
    "remote_endpoint_info": {
        "local_hostname": "primary.example",
        "local_client": "configured-client",
        "secure_peer": True,
        "service": "vnetd-auth-only",
        "exe_name": "vnetd",
        "local_user": "root",
        "local_group": "root",
        "pid": 20,
    },
}


class SecureMetadataProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def test_reads_badfeed_frame(self):
        payload = json.dumps(METADATA).encode()
        sock = AsyncMock()
        sock.reader.readexactly = AsyncMock(
            side_effect=[
                VNETD_PROXY_MAGIC.to_bytes(4, "big") + len(payload).to_bytes(4, "big"),
                payload,
            ]
        )

        with patch("utils.network.PBXSocket", return_value=sock):
            result = await get_vnetd_secure_metadata("host")

        self.assertEqual(result, METADATA)
        sock.handshake.assert_awaited_once_with("vnetd-auth-only")
        sock.sendall.assert_awaited_once_with(b"4\x00")
        sock.close.assert_awaited_once()

    async def test_rejects_an_unexpected_magic(self):
        sock = AsyncMock()
        sock.reader.readexactly = AsyncMock(return_value=b"BAD!" + b"\x00" * 4)

        with (
            patch("utils.network.PBXSocket", return_value=sock),
            self.assertRaisesRegex(RuntimeError, "unexpected vnetd proxy magic"),
        ):
            await get_vnetd_secure_metadata("host")

        sock.close.assert_awaited_once()

    async def test_unavailable_extension_is_an_expected_connection_failure(self):
        sock = AsyncMock()
        sock.handshake.side_effect = RuntimeError("extension unavailable")

        with (
            patch("utils.network.PBXSocket", return_value=sock),
            self.assertRaises(ConnectionError),
        ):
            await get_vnetd_secure_metadata("host")

        sock.close.assert_awaited_once()

    async def test_eof_before_header_is_an_expected_connection_failure(self):
        sock = AsyncMock()
        sock.reader.readexactly.side_effect = asyncio.IncompleteReadError(b"", 8)

        with (
            patch("utils.network.PBXSocket", return_value=sock),
            self.assertRaisesRegex(ConnectionError, "closed without secure metadata"),
        ):
            await get_vnetd_secure_metadata("host")

        sock.close.assert_awaited_once()

    async def test_eof_during_json_is_an_expected_connection_failure(self):
        sock = AsyncMock()
        sock.reader.readexactly.side_effect = [
            VNETD_PROXY_MAGIC.to_bytes(4, "big") + (10).to_bytes(4, "big"),
            asyncio.IncompleteReadError(b"{}", 10),
        ]

        with (
            patch("utils.network.PBXSocket", return_value=sock),
            self.assertRaisesRegex(ConnectionError, "closed during secure metadata"),
        ):
            await get_vnetd_secure_metadata("host")

        sock.close.assert_awaited_once()


class SecureMetadataOutputTests(unittest.TestCase):
    def scanner(self, verbose=0):
        scanner = GetSecureVnetdInfo("host", verbose=verbose)
        scanner.metadata = METADATA
        return scanner

    def test_compact_output_contains_inventory_fields(self):
        text = self.scanner()._text()
        self.assertIn("primary.example", text)
        self.assertIn("configured-client", text)
        self.assertIn("domain-id (NBCA)", text)
        self.assertNotIn("daemon PID", text)

    def test_verbose_output_contains_process_fields(self):
        text = self.scanner(verbose=1)._text()
        self.assertIn("root:root", text)
        self.assertIn("daemon PID", text)
        self.assertIn("proxy version", text)

    def test_json_preserves_the_complete_metadata(self):
        self.assertEqual(self.scanner()._json(), {"vnetd-secure": METADATA})
