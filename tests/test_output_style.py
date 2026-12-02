import io
import unittest
from unittest.mock import patch

from GetConfigInfos import output
from GetConfigInfos.main import SUMMARY_HEADERS, format_summary, format_target_header
from GetConfigInfos.vxss import TestVxssConfig

VXSS_INFO = {
    "USE_VXSS": "PROHIBITED",
    "USE_AUTHENTICATION": "OFF",
    "VXSS_NETWORK": [],
    "AUTHENTICATION_DOMAIN": [
        {
            "domain": "eu.example.corp",
            "comment": "ADDED AUTOMATICALLY",
            "mechanism": "NIS",
            "broker": "primary.eu.example.corp",
            "port": 0,
        },
        {
            "domain": "TOMCAT@primary.eu.example.corp",
            "comment": "ADDED AUTOMATICALLY",
            "mechanism": "VXPD",
            "broker": "primary.eu.example.corp",
            "port": 0,
        },
    ],
}

PRIMARY_DATA = {
    "vnetd": {"version": "1040000", "primary-server": "primary.example"},
    "pbx": {
        "extensions": {"bpcd": True, "vnetd": True, "SearchBroker": False},
        "guessed_role": "Primary Server",
    },
}


class TtyStream(io.StringIO):
    def isatty(self):
        return True


class ColorModeTests(unittest.TestCase):
    def tearDown(self):
        output.configure(output.ColorMode.NEVER)

    def test_disabled_by_default_without_configure(self):
        output.configure(output.ColorMode.NEVER)
        self.assertFalse(output.enabled())
        self.assertEqual(output.style("text", "red"), "text")

    def test_always_colors_even_when_redirected(self):
        self.assertTrue(output.configure(output.ColorMode.ALWAYS, io.StringIO()))
        self.assertEqual(output.style("text", "red"), "\033[31mtext\033[0m")

    def test_auto_colors_a_terminal(self):
        with patch.dict("os.environ", {}, clear=True):
            self.assertTrue(output.configure(output.ColorMode.AUTO, TtyStream()))

    def test_auto_stays_plain_when_redirected(self):
        self.assertFalse(output.configure(output.ColorMode.AUTO, io.StringIO()))

    def test_auto_honors_no_color(self):
        with patch.dict("os.environ", {"NO_COLOR": "1"}):
            self.assertFalse(output.configure(output.ColorMode.AUTO, TtyStream()))

    def test_strip_removes_escapes(self):
        output.configure(output.ColorMode.ALWAYS, io.StringIO())
        self.assertEqual(output.strip(output.style("text", "red", "bold")), "text")

    def test_empty_values_are_dimmed_whatever_the_asked_style(self):
        output.configure(output.ColorMode.ALWAYS, io.StringIO())
        self.assertEqual(
            output.value("Unknown", names=("green",)), "\033[2mUnknown\033[0m"
        )
        self.assertEqual(output.value("10.4", names=("green",)), "\033[32m10.4\033[0m")


class ChannelTests(unittest.TestCase):
    """
    Results go to stdout and logs to stderr, so one of the two can be a
    terminal while the other is a file. Colour has to be judged per stream.
    """

    def tearDown(self):
        output.configure(output.ColorMode.NEVER)

    def test_auto_judges_each_stream_on_its_own(self):
        with patch.dict("os.environ", {}, clear=True):
            output.configure(output.ColorMode.AUTO, TtyStream(), io.StringIO())
        self.assertTrue(output.enabled(output.Channel.RESULT))
        self.assertFalse(output.enabled(output.Channel.DIAG))

    def test_auto_judges_a_terminal_diagnostic_stream_alone(self):
        with patch.dict("os.environ", {}, clear=True):
            output.configure(output.ColorMode.AUTO, io.StringIO(), TtyStream())
        self.assertFalse(output.enabled(output.Channel.RESULT))
        self.assertTrue(output.enabled(output.Channel.DIAG))

    def test_diag_style_follows_the_diagnostic_channel(self):
        with patch.dict("os.environ", {}, clear=True):
            output.configure(output.ColorMode.AUTO, io.StringIO(), TtyStream())
        self.assertEqual(output.style("x", "red"), "x")
        self.assertEqual(output.diag_style("x", "red"), "\033[31mx\033[0m")

    def test_always_and_never_set_both_channels(self):
        output.configure(output.ColorMode.ALWAYS, io.StringIO(), io.StringIO())
        self.assertTrue(output.enabled(output.Channel.DIAG))
        output.configure(output.ColorMode.NEVER, TtyStream(), TtyStream())
        self.assertFalse(output.enabled(output.Channel.DIAG))

    def test_explicit_always_beats_no_color(self):
        # NO_COLOR governs auto; asking for colour outright overrides it
        with patch.dict("os.environ", {"NO_COLOR": "1"}):
            output.configure(output.ColorMode.ALWAYS, io.StringIO(), io.StringIO())
        self.assertTrue(output.enabled(output.Channel.RESULT))
        self.assertTrue(output.enabled(output.Channel.DIAG))

    def test_configure_still_returns_the_result_flag(self):
        self.assertTrue(
            output.configure(output.ColorMode.ALWAYS, io.StringIO(), io.StringIO())
        )

    def test_enabled_reports_the_result_channel_by_default(self):
        with patch.dict("os.environ", {}, clear=True):
            output.configure(output.ColorMode.AUTO, io.StringIO(), TtyStream())
        self.assertFalse(output.enabled())


class StyledLayoutTests(unittest.TestCase):
    def setUp(self):
        output.configure(output.ColorMode.ALWAYS, io.StringIO())

    def tearDown(self):
        output.configure(output.ColorMode.NEVER)

    def test_summary_stays_aligned_once_styles_are_stripped(self):
        rows = [
            (
                "10.0.0.1",
                "Primary Server",
                "10.4 ( 1040000 )",
                "primary.example",
                "2/3",
            ),
            ("10.0.0.200", "Unknown", "Unknown", "Unknown", "0/46"),
        ]
        lines = [output.strip(line) for line in format_summary(rows).splitlines()]

        self.assertEqual(len(lines), 3)
        for column in SUMMARY_HEADERS[1:]:
            offset = lines[0].index(column)
            for line in lines[1:]:
                # Every cell of the column starts at the header's offset
                self.assertNotEqual(line[offset], " ", line)
                self.assertEqual(line[offset - 1], " ", line)

    def test_summary_is_colored_and_dims_empty_values(self):
        line = format_summary([("h", "Unknown", "Unknown", "Unknown", "0/46")])

        self.assertIn("\033[", line)
        self.assertIn("\033[2mUnknown", line)

    def test_target_header_mentions_role_and_version(self):
        title, rule = output.strip(
            format_target_header("10.0.0.1", PRIMARY_DATA)
        ).splitlines()

        self.assertEqual(
            title, "10.0.0.1 · Primary Server · NetBackup 10.4 ( 1040000 )"
        )
        self.assertEqual(rule, "─" * len(title))


class VxssDomainLayoutTests(unittest.TestCase):
    def tearDown(self):
        output.configure(output.ColorMode.NEVER)

    def _scanner(self, verbose):
        scanner = TestVxssConfig("host", verbose=verbose)
        scanner.vxss_info = VXSS_INFO
        return scanner

    def test_default_tabulates_domains_and_states_the_broker_once(self):
        text = output.strip(self._scanner(verbose=False)._text())

        self.assertEqual(
            text.splitlines(),
            [
                "  USE_VXSS              PROHIBITED",
                "  USE_AUTHENTICATION    OFF",
                "  domains (2)           broker primary.eu.example.corp:0",
                "    eu.example.corp                 NIS",
                "    TOMCAT@primary.eu.example.corp  VXPD",
            ],
        )

    def test_differing_brokers_get_their_own_column(self):
        info = dict(VXSS_INFO)
        info["AUTHENTICATION_DOMAIN"] = [
            VXSS_INFO["AUTHENTICATION_DOMAIN"][0],
            dict(VXSS_INFO["AUTHENTICATION_DOMAIN"][1], broker="other.example.corp"),
        ]
        scanner = self._scanner(verbose=False)
        scanner.vxss_info = info

        lines = output.strip(scanner._text()).splitlines()

        self.assertIn("domains (2)", lines[2])
        self.assertIn("2 brokers", lines[2])
        self.assertIn("other.example.corp:0", lines[4])

    def test_verbose_keeps_the_bp_conf_format(self):
        text = output.strip(self._scanner(verbose=True)._text())

        self.assertIn(
            'AUTHENTICATION_DOMAIN    eu.example.corp "ADDED AUTOMATICALLY" NIS '
            "primary.eu.example.corp 0",
            text,
        )

    def test_weak_settings_are_flagged_in_red(self):
        output.configure(output.ColorMode.ALWAYS, io.StringIO())
        text = self._scanner(verbose=False)._text()

        self.assertIn("\033[31mPROHIBITED\033[0m", text)
        self.assertIn("\033[31mOFF\033[0m", text)


if __name__ == "__main__":
    unittest.main()
