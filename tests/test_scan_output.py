import io
import logging
import unittest
from contextlib import redirect_stdout
from unittest.mock import AsyncMock, patch

from GetConfigInfos.common import ScanState
from GetConfigInfos.generic import ScanBaseClass
from GetConfigInfos.main import (
    OutputFormat,
    ScanResult,
    format_summary,
    scan,
    scan_targets,
    summarize,
)
from GetConfigInfos.pbx import ListPbxExtensions
from GetConfigInfos.vxss import TestVxssConfig

PRIMARY_DATA = {
    "vnetd": {"version": "1040000", "primary-server": "primary.example"},
    "pbx": {
        "extensions": {"bpcd": True, "vnetd": True, "SearchBroker": False},
        "guessed_role": "Primary Server",
    },
}


class EmptyScanner(ScanBaseClass):
    def name(self):
        return "EMPTY"

    async def _run(self):
        pass

    def _text(self):
        return ""

    def _json(self):
        return {"empty": {}}


class SummaryTests(unittest.TestCase):
    def test_row_is_built_from_scan_data(self):
        self.assertEqual(
            summarize("10.0.0.1", PRIMARY_DATA),
            (
                "10.0.0.1",
                "Primary Server",
                "10.4 ( 1040000 )",
                "primary.example",
                "2/3",
            ),
        )

    def test_row_of_a_target_without_results(self):
        self.assertEqual(
            summarize("10.0.0.2", {}),
            ("10.0.0.2", "Unknown", "Unknown", "Unknown", "0/0"),
        )

    def test_version_and_primary_fall_back_to_the_api(self):
        """
        A server enforcing secure communications closes the cleartext vnetd
        channel as soon as a request arrives, so its version has to come from
        the REST API, which reports it on /security/serverinfo.
        """
        data = {
            "vnetd": {"version": "Unknown", "primary-server": "Unknown"},
            "pbx": {"extensions": {"vnetd": True}, "guessed_role": "Primary Server"},
            "api": {
                "security": {
                    "serverinfo": {
                        "serverName": "primary.example",
                        "nbuVersion": "10.4",
                    }
                }
            },
        }

        self.assertEqual(
            summarize("10.0.0.1", data),
            ("10.0.0.1", "Primary Server", "10.4", "primary.example", "1/1"),
        )

    def test_vnetd_is_preferred_when_it_answers(self):
        # Its packed code carries more than the API's plain string
        data = dict(PRIMARY_DATA) | {
            "api": {"security": {"serverinfo": {"nbuVersion": "9.1"}}}
        }

        self.assertEqual(summarize("10.0.0.1", data)[2], "10.4 ( 1040000 )")

    def test_an_api_scan_without_serverinfo_leaves_the_version_unknown(self):
        # properties and servertime answered, serverinfo timed out: that is
        # the one endpoint carrying the version
        data = {
            "vnetd": {"version": "Unknown", "primary-server": "Unknown"},
            "api": {"security": {"properties": {"ssoEnabled": False}}},
        }

        row = summarize("10.0.0.1", data)

        self.assertEqual(row[2], "Unknown")
        self.assertEqual(row[3], "Unknown")

    def test_columns_are_aligned(self):
        lines = format_summary(
            [summarize("10.0.0.1", PRIMARY_DATA), summarize("h", {})]
        ).splitlines()

        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[0].startswith("TARGET"))
        self.assertEqual(lines[0].index("ROLE"), lines[1].index("Primary Server"))
        self.assertEqual(lines[0].index("ROLE"), lines[2].index("Unknown"))


class PbxTextTests(unittest.TestCase):
    def _scanner(self, verbose, found=("bpcd", "vnetd")):
        scanner = ListPbxExtensions("host", verbose=verbose)
        scanner._state = ScanState.SUCCESS
        scanner.extension_states = {ext: ext in found for ext in scanner.PBX_EXTENSIONS}
        return scanner

    def test_default_output_is_role_then_compact_list(self):
        total = len(ListPbxExtensions.PBX_EXTENSIONS)

        self.assertEqual(
            self._scanner(verbose=False).text().splitlines(),
            [
                "  role          Client",
                f"  extensions    2/{total} reachable",
                "                bpcd, vnetd",
            ],
        )

    def test_default_output_without_any_extension(self):
        total = len(ListPbxExtensions.PBX_EXTENSIONS)

        self.assertEqual(
            self._scanner(verbose=False, found=()).text().splitlines(),
            ["  role          Unknown", f"  extensions    0/{total} reachable"],
        )

    def test_long_list_is_wrapped_inside_the_value_column(self):
        found = ListPbxExtensions.PRIMARY_PBX_EXTENSIONS
        lines = self._scanner(verbose=False, found=found).text().splitlines()

        self.assertGreater(len(lines), 3)
        self.assertTrue(all(len(line) <= 78 for line in lines))
        # Continuation lines start under the value column, not at the margin
        offset = lines[1].index(f"{len(found)}/")
        for line in lines[2:]:
            self.assertEqual(line.index(line.strip()[0]), offset)

    def test_verbose_output_lists_every_extension_with_its_state(self):
        text = self._scanner(verbose=True).text()
        lines = text.splitlines()

        self.assertEqual(lines[0], "  role          Client")
        self.assertIn("    bpcd     ", text)
        self.assertIn("[ERROR]", text)
        self.assertEqual(len(lines), len(ListPbxExtensions.PBX_EXTENSIONS) + 2)


class ScanOutputTests(unittest.IsolatedAsyncioTestCase):
    async def test_empty_section_reads_no_information(self):
        with patch("GetConfigInfos.main.NBU_SCANNERS", [EmptyScanner]):
            result = await scan("host", 1, 1, False, OutputFormat.PLAIN)

        self.assertEqual(result.text, "EMPTY\n  no information")
        self.assertEqual(result.data, {"empty": {}})

    async def test_section_title_carries_its_gloss(self):
        class GlossedScanner(EmptyScanner):
            def gloss(self):
                return "what it reports"

        with patch("GetConfigInfos.main.NBU_SCANNERS", [GlossedScanner]):
            result = await scan("host", 1, 1, False, OutputFormat.PLAIN)

        self.assertTrue(result.text.startswith("EMPTY · what it reports\n"))

    async def test_sections_are_separated_by_a_blank_line(self):
        with patch("GetConfigInfos.main.NBU_SCANNERS", [EmptyScanner, EmptyScanner]):
            result = await scan("host", 1, 1, False, OutputFormat.PLAIN)

        self.assertEqual(result.text.count("\n\n"), 1)

    async def test_target_block_starts_with_a_descriptive_header(self):
        async def fake_scan(target, jobs, timeout, verbose, out_format):
            return ScanResult(target, PRIMARY_DATA, "body")

        output = io.StringIO()
        with (
            patch("GetConfigInfos.main.scan", side_effect=fake_scan),
            redirect_stdout(output),
        ):
            await scan_targets(["10.0.0.1"], 1, 1, False, OutputFormat.PLAIN)

        lines = output.getvalue().splitlines()
        self.assertEqual(
            lines[0], "10.0.0.1 · Primary Server · NetBackup 10.4 ( 1040000 )"
        )
        # The rule underlines exactly the title above it
        self.assertEqual(lines[1], "─" * len(lines[0]))
        self.assertEqual(lines[2], "")
        self.assertEqual(lines[3], "body")

    async def test_plain_output_ends_with_summary_in_input_order(self):
        async def fake_scan(target, jobs, timeout, verbose, out_format):
            return ScanResult(target, PRIMARY_DATA, f"results for {target}")

        output = io.StringIO()
        with (
            patch("GetConfigInfos.main.scan", side_effect=fake_scan),
            redirect_stdout(output),
        ):
            await scan_targets(["b", "a"], 2, 1, False, OutputFormat.PLAIN)

        summary = output.getvalue().split("[nbuscan summary]\n")[1].splitlines()
        self.assertEqual([line.split()[0] for line in summary], ["TARGET", "b", "a"])

    async def test_single_target_and_json_have_no_summary(self):
        async def fake_scan(target, jobs, timeout, verbose, out_format):
            return ScanResult(target, PRIMARY_DATA, f"results for {target}")

        for targets, out_format in (
            (["a"], OutputFormat.PLAIN),
            (["a", "b"], OutputFormat.JSON),
        ):
            output = io.StringIO()
            with (
                patch("GetConfigInfos.main.scan", side_effect=fake_scan),
                redirect_stdout(output),
            ):
                await scan_targets(targets, 2, 1, False, out_format)

            self.assertNotIn("[nbuscan summary]", output.getvalue())

    async def test_missing_vxss_info_is_not_a_warning(self):
        sock = AsyncMock()
        sock.get_security_info.return_value = None

        with (
            patch("GetConfigInfos.vxss.open_vnetd_socket", return_value=sock),
            self.assertNoLogs(level=logging.WARNING),
        ):
            scanner = TestVxssConfig("host")
            await scanner.run()

        self.assertEqual(scanner.text(), "no information")


if __name__ == "__main__":
    unittest.main()
