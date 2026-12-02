import asyncio
import unittest
from unittest.mock import AsyncMock

from GetConfigInfos.common import NbuComponentType, ScanState
from GetConfigInfos.generic import ScanBaseClass


class CountingScanner(ScanBaseClass):
    def __init__(self):
        super().__init__("target")
        self.runs = 0

    def name(self):
        return "counting"

    async def _run(self):
        self.runs += 1
        await asyncio.sleep(0)

    def _text(self):
        return str(self.runs)

    def _json(self):
        return {"runs": self.runs}


class RoleScanner(CountingScanner):
    """Stand-in for ListPbxExtensions: it can guess the target's role."""

    def __init__(self, role=NbuComponentType.PRIMARY):
        super().__init__()
        self.role = role

    def guess_role(self):
        return self.role


class PrimaryOnlyScanner(CountingScanner):
    _SCANNABLE_COMPONENTS = {NbuComponentType.PRIMARY}


class ComponentTypeTests(unittest.IsolatedAsyncioTestCase):
    async def test_role_is_read_from_an_already_finished_scanner(self):
        role_scanner = RoleScanner()
        await role_scanner.run()
        scanner = PrimaryOnlyScanner()
        scanner.scanners = [role_scanner, scanner]

        self.assertEqual(await scanner._component_type(), NbuComponentType.PRIMARY)

    async def test_role_scanner_is_run_when_it_has_not_yet(self):
        role_scanner = RoleScanner()
        scanner = PrimaryOnlyScanner()
        scanner.scanners = [role_scanner, scanner]

        self.assertEqual(await scanner._component_type(), NbuComponentType.PRIMARY)
        self.assertEqual(role_scanner.runs, 1)

    async def test_a_finished_role_scanner_does_not_skip_a_matching_scan(self):
        # Whether the role scanner finished first must not decide if this
        # scan runs: it used to be skipped in that case
        role_scanner = RoleScanner()
        await role_scanner.run()
        scanner = PrimaryOnlyScanner()
        scanner.scanners = [role_scanner, scanner]

        await scanner.run()

        self.assertEqual(scanner.state, ScanState.SUCCESS)
        self.assertEqual(scanner.runs, 1)

    async def test_scan_is_skipped_when_the_role_does_not_match(self):
        role_scanner = RoleScanner(role=NbuComponentType.CLIENT)
        await role_scanner.run()
        scanner = PrimaryOnlyScanner()
        scanner.scanners = [role_scanner, scanner]

        await scanner.run()

        self.assertEqual(scanner.state, ScanState.SKIPPED)
        self.assertEqual(scanner.runs, 0)

    async def test_missing_role_scanner_is_reported(self):
        scanner = PrimaryOnlyScanner()
        scanner.scanners = [scanner]

        with self.assertRaisesRegex(RuntimeError, "No ListPbxExtensions"):
            await scanner._component_type()

    async def test_failed_role_scanner_is_reported(self):
        role_scanner = RoleScanner()
        role_scanner._run = AsyncMock(side_effect=RuntimeError("boom"))
        scanner = PrimaryOnlyScanner()
        scanner.scanners = [role_scanner, scanner]

        with self.assertRaisesRegex(RuntimeError, "ListPbxExtensions failed"):
            await scanner._component_type()


class ScannerLifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def test_concurrent_and_repeated_runs_execute_scanner_once(self):
        scanner = CountingScanner()

        await asyncio.gather(scanner.run(), scanner.run())
        await scanner.run()

        self.assertEqual(scanner.runs, 1)
        self.assertEqual(scanner.state, ScanState.SUCCESS)

    async def test_cancellation_does_not_leave_scanner_running(self):
        scanner = CountingScanner()
        scanner._run = AsyncMock(side_effect=asyncio.CancelledError)

        with self.assertRaises(asyncio.CancelledError):
            await scanner.run()

        self.assertEqual(scanner.state, ScanState.ERROR)
