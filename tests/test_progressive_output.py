"""
A target's results have to reach the reader as soon as that target is done.

They already did on a terminal, which line-buffers, but not through a pipe,
a file or a pager: Python then buffers by block and the whole scan arrives at
once when the process exits. Measured on one fast and one slow target, the
fast one's block was ready at 0.5s and appeared at 17.9s, with the exit.
"""

import asyncio
import contextlib
import unittest
from unittest.mock import patch

from GetConfigInfos.generic import ScanBaseClass
from GetConfigInfos.main import OutputFormat, scan_targets


class RecordingStream:
    """
    Stands in for a pipe, recording writes and flushes in the order they come
    """

    def __init__(self):
        self.events: list[tuple[str, str]] = []

    def write(self, text: str) -> int:
        if text.strip():
            self.events.append(("write", text.strip()))
        return len(text)

    def flush(self) -> None:
        self.events.append(("flush", ""))

    def isatty(self) -> bool:
        return False


class PacedScanner(ScanBaseClass):
    """
    Finishes sooner for the target named "fast", so completion order is known
    """

    def name(self):
        return "PACED"

    async def _run(self):
        await asyncio.sleep(0 if self.host == "fast" else 0.1)

    def _text(self):
        return f"body-{self.host}"

    def _json(self):
        return {"paced": {}}


class ProgressiveOutputTests(unittest.IsolatedAsyncioTestCase):
    async def run_scan(self, targets):
        stream = RecordingStream()
        with (
            patch("GetConfigInfos.main.NBU_SCANNERS", [PacedScanner]),
            contextlib.redirect_stdout(stream),
        ):
            await scan_targets(targets, 2, 1, 0, OutputFormat.PLAIN)
        return stream.events

    async def test_a_target_is_flushed_before_the_next_one_is_written(self):
        events = await self.run_scan(["slow", "fast"])

        # The body arrives joined to its section title, so match loosely
        order = [text or kind for kind, text in events]
        fast = next(i for i, t in enumerate(order) if "body-fast" in t)
        slow = next(i for i, t in enumerate(order) if "body-slow" in t)
        self.assertLess(fast, slow, order)
        self.assertIn("flush", order[fast:slow], order)

    async def test_every_target_is_flushed(self):
        events = await self.run_scan(["slow", "fast"])

        flushes = sum(1 for kind, _ in events if kind == "flush")
        self.assertGreaterEqual(flushes, 2)

    async def test_a_single_target_is_flushed_too(self):
        events = await self.run_scan(["only"])

        self.assertIn(("flush", ""), events)


if __name__ == "__main__":
    unittest.main()
