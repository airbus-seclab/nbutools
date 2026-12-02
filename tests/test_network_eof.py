import logging
import unittest
from unittest.mock import AsyncMock, patch

from GetConfigInfos.common import ScanState
from GetConfigInfos.vxss import TestVxssConfig
from utils.network import VNETDSocket


class ClosedSock:
    """
    A peer that sends the given chunks, then closes the connection

    Reads past that point return b"" the way a StreamReader does at EOF, and
    they do so without ever suspending. The call budget turns the resulting
    runaway loop into a quick failure instead of a frozen test suite.
    """

    class Writer:
        """Accepts whatever is sent: only the read side is under test."""

        def write(self, data):
            pass

        async def drain(self):
            pass

    def __init__(self, *chunks, budget=10):
        self.chunks = list(chunks)
        self.budget = budget
        self.calls = 0
        self.writer = self.Writer()

    async def recv(self, length=4096):
        self.calls += 1
        if self.calls > self.budget:
            raise AssertionError("kept reading past EOF instead of giving up")
        return self.chunks.pop(0) if self.chunks else b""

    async def close(self):
        pass


def socket_on(*chunks):
    sock = VNETDSocket("host")
    sock.sock = ClosedSock(*chunks)
    return sock


class ReadValueTests(unittest.IsolatedAsyncioTestCase):
    async def test_complete_value_is_returned(self):
        self.assertEqual(await socket_on(b"1", b"0", b"\x00").read_value(), b"10\x00")

    async def test_value_truncated_by_a_closed_connection_is_an_error(self):
        # Used to spin forever: the accumulated data stayed non-empty and its
        # last byte was never the NUL terminator
        with self.assertRaises(ConnectionError):
            await socket_on(b"4").read_value()

    async def test_connection_closed_before_the_value_is_an_error(self):
        with self.assertRaises(ConnectionError):
            await socket_on().read_value()

    async def test_reading_a_string_reports_the_closed_connection(self):
        with self.assertRaises(ConnectionError):
            await socket_on(b"abc").read_string()

    async def test_reading_an_int_reports_the_closed_connection(self):
        # read_int only converts ValueError into None, so this must surface
        with self.assertRaises(ConnectionError):
            await socket_on(b"12").read_int()


class TruncatedScanTests(unittest.IsolatedAsyncioTestCase):
    async def test_scanner_fails_instead_of_hanging_on_a_closed_connection(self):
        sock = socket_on(b"0\x00", b"1")

        with patch("GetConfigInfos.vxss.open_vnetd_socket", return_value=sock):
            scanner = TestVxssConfig("host")
            await scanner.run()

        self.assertEqual(scanner.state, ScanState.ERROR)

    async def test_a_target_closing_the_connection_is_not_a_warning(self):
        # Hosts hanging up on a probe are routine, so they must not clutter
        # the default output
        sock = socket_on(b"0\x00", b"1")

        with (
            patch("GetConfigInfos.vxss.open_vnetd_socket", return_value=sock),
            self.assertNoLogs(level=logging.WARNING),
        ):
            await TestVxssConfig("host").run()

    async def test_an_unexpected_failure_is_still_a_warning(self):
        scanner = TestVxssConfig("host")
        scanner._run = AsyncMock(side_effect=ValueError("unexpected"))

        with self.assertLogs(level=logging.WARNING):
            await scanner.run()

        self.assertEqual(scanner.state, ScanState.ERROR)


if __name__ == "__main__":
    unittest.main()
