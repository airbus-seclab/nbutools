import asyncio
import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from GetConfigInfos.main import OutputFormat, ScanResult, scan_targets


class ParallelScanTests(unittest.IsolatedAsyncioTestCase):
    async def test_target_concurrency_is_bounded_by_jobs(self):
        active = 0
        peak = 0

        async def fake_scan(target, jobs, timeout, verbose, out_format):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.01)
            active -= 1
            return ScanResult(target, {"target": target}, "")

        with patch("GetConfigInfos.main.scan", side_effect=fake_scan):
            results = await scan_targets(
                ["one", "two", "three", "four"],
                jobs=2,
                timeout=1,
                verbose=False,
                out_format=OutputFormat.JSON,
            )

        self.assertEqual(peak, 2)
        self.assertEqual(set(results), {"one", "two", "three", "four"})

    async def test_plain_results_are_printed_as_complete_target_blocks(self):
        async def fake_scan(target, jobs, timeout, verbose, out_format):
            if target == "slow":
                await asyncio.sleep(0.01)
            return ScanResult(target, {}, f"results for {target}")

        output = io.StringIO()
        with (
            patch("GetConfigInfos.main.scan", side_effect=fake_scan),
            redirect_stdout(output),
        ):
            await scan_targets(
                ["slow", "fast"],
                jobs=2,
                timeout=1,
                verbose=False,
                out_format=OutputFormat.PLAIN,
            )

        self.assertLess(
            output.getvalue().index("fast"), output.getvalue().index("slow")
        )
