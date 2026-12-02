"""
How much detail the results carry, and how much the log says, used to be one
dial: the full PBX table only appeared once logging was raised to INFO, which
buried it under INFO lines. They are separate now, and this pins the ladder.
"""

import logging
import unittest
from unittest.mock import patch

from GetConfigInfos.generic import ScanBaseClass
from GetConfigInfos.main import (
    OutputFormat,
    build_parser,
    resolve_log_level,
    scan,
)
from utils.logfmt import current_target


class EmptyScanner(ScanBaseClass):
    """
    A scanner that reports nothing, so these tests see only the plumbing

    Defined here rather than imported from test_scan_output: discover loads
    the test modules as top level, so a cross-test import works under one
    invocation and breaks under the other.
    """

    def name(self):
        return "EMPTY"

    async def _run(self):
        pass

    def _text(self):
        return ""

    def _json(self):
        return {"empty": {}}


class LadderTests(unittest.TestCase):
    def test_the_whole_ladder(self):
        cases = [
            # (verbose, quiet, log_level, expected)
            (0, False, None, logging.WARNING),
            (1, False, None, logging.WARNING),
            (2, False, None, logging.INFO),
            (3, False, None, logging.DEBUG),
            (4, False, None, logging.DEBUG),
            (0, True, None, logging.ERROR),
            (0, False, "DEBUG", logging.DEBUG),
            (1, False, "ERROR", logging.ERROR),  # -l beats the -v count
            (2, True, None, logging.ERROR),  # -q beats -vv
            (2, True, "DEBUG", logging.ERROR),  # -q beats -l
        ]
        for verbose, quiet, level, expected in cases:
            with self.subTest(verbose=verbose, quiet=quiet, log_level=level):
                self.assertEqual(resolve_log_level(verbose, quiet, level), expected)

    def test_a_single_v_does_not_raise_logging(self):
        # The whole point: full results without the INFO noise
        self.assertEqual(resolve_log_level(1, False, None), logging.WARNING)


class DetailTests(unittest.IsolatedAsyncioTestCase):
    async def test_detail_is_the_verbose_count_not_the_log_level(self):
        seen = []

        class Spy(EmptyScanner):
            def __init__(self, *a, **kw):
                super().__init__(*a, **kw)
                seen.append(self.verbose)

        with patch("GetConfigInfos.main.NBU_SCANNERS", [Spy]):
            await scan("host", 1, 1, 2, OutputFormat.PLAIN)

        self.assertEqual(seen, [2])

    async def test_detail_survives_a_quiet_log_level(self):
        # -v -q is full results with errors only, so detail cannot be read
        # back off the logger
        seen = []

        class Spy(EmptyScanner):
            def __init__(self, *a, **kw):
                super().__init__(*a, **kw)
                seen.append(self.verbose)

        logging.getLogger().setLevel(logging.ERROR)
        self.addCleanup(logging.getLogger().setLevel, logging.WARNING)
        with patch("GetConfigInfos.main.NBU_SCANNERS", [Spy]):
            await scan("host", 1, 1, 1, OutputFormat.PLAIN)

        self.assertEqual(seen, [1])

    async def test_the_target_is_in_context_during_a_scan(self):
        seen = []

        class Spy(EmptyScanner):
            async def _run(self):
                seen.append(current_target.get())

        with patch("GetConfigInfos.main.NBU_SCANNERS", [Spy]):
            await scan("10.0.0.7", 1, 1, 0, OutputFormat.PLAIN)

        self.assertEqual(seen, ["10.0.0.7"])


class FlagTests(unittest.TestCase):
    def test_short_c_disables_colour(self):
        args = build_parser().parse_args(["-i", "list", "-c"])
        self.assertEqual(args.color, "never")

    def test_long_no_color_still_works(self):
        args = build_parser().parse_args(["-i", "list", "--no-color"])
        self.assertEqual(args.color, "never")

    def test_log_level_is_unspecified_by_default(self):
        # So an explicit -l WARNING can be told from no -l at all
        args = build_parser().parse_args(["-i", "list"])
        self.assertIsNone(args.log_level)

    def test_verbose_counts(self):
        args = build_parser().parse_args(["-i", "list", "-vv"])
        self.assertEqual(args.verbose, 2)


if __name__ == "__main__":
    unittest.main()
