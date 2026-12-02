"""
The log line states its level, its target and where it came from, in
columns, so five targets scanned at once stay readable when their lines
interleave.
"""

import asyncio
import contextlib
import io
import logging
import pathlib
import re
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor

from GetConfigInfos import output
from GetConfigInfos.vxss import TestVxssConfig
from utils.logfmt import (
    TAG_WIDTH,
    ScanFormatter,
    current_target,
    set_target,
    setup_logging,
)
from utils.network import NBUSocket


def esc(name: str) -> str:
    """
    The full escape sequence for a style

    Asserting on the bare code would be meaningless: CODES["bold"] is "1",
    which occurs inside any target containing that digit.
    """
    return f"\033[{output.CODES[name]}m"


def record(level=logging.WARNING, name="utils.network", msg="boom"):
    return logging.LogRecord(name, level, "f.py", 1, msg, None, None)


class ColumnTests(unittest.TestCase):
    def setUp(self):
        output.configure(output.ColorMode.NEVER)
        set_target("")

    def test_level_target_and_tag_precede_the_message(self):
        set_target("10.0.0.1")
        line = ScanFormatter().format(record())
        self.assertRegex(line, r"^WARNING\s+10\.0\.0\.1\s+network\s+boom$")

    def test_a_record_without_a_target_still_renders(self):
        # Argument validation and the summary run outside any target's work
        line = ScanFormatter().format(record(msg="--jobs is too high"))
        self.assertIn("--jobs is too high", line)
        self.assertNotIn("None", line)

    def test_a_long_target_overflows_rather_than_truncating(self):
        # A clipped FQDN would defeat the point of naming the target
        set_target("fr0-nbuia29-p95.eu.airbus.corp")
        line = ScanFormatter().format(record())
        self.assertIn("fr0-nbuia29-p95.eu.airbus.corp", line)
        self.assertTrue(line.endswith("boom"))

    def test_a_foreign_logger_keeps_its_full_name(self):
        # So aiohttp's records cannot pass themselves off as one of ours
        line = ScanFormatter().format(record(name="aiohttp.client"))
        self.assertIn("aiohttp.client", line)

    def test_a_project_logger_is_shortened(self):
        line = ScanFormatter().format(record(name="GetConfigInfos.api"))
        self.assertIn("api", line)
        self.assertNotIn("GetConfigInfos", line)

    def test_an_escape_in_the_target_is_neutralised(self):
        # A target comes from a list file or a certificate, so it is
        # attacker-influenced text reaching a terminal
        set_target("evil\033[31mhost")
        line = ScanFormatter().format(record())
        self.assertNotIn("\033", line)

    def test_every_control_sequence_in_the_target_is_neutralised(self):
        """
        nbumap takes its next target from the scanned host's own answer, so
        these bytes are chosen by the host being scanned, not by the operator.
        """
        hostile = {
            "clear screen": "evil\033[2J\033[Hhost",
            "terminal reset": "evil\033chost",
            "window title": "evil\033]0;pwned\007host",
            "hide cursor": "evil\033[?25lhost",
            "carriage return": "evil\rhost",
            "forged record": "a\nWARNING 1.2.3.4   api     forged",
            "bell": "evil\ahost",
            "backspace": "evil\bhost",
        }
        for label, target in hostile.items():
            with self.subTest(label):
                set_target(target)
                line = ScanFormatter().format(record())
                self.assertEqual(
                    [c for c in line if ord(c) < 32 or ord(c) == 127],
                    [],
                    f"{label} left a control character in the line",
                )

    def test_a_control_sequence_in_the_message_is_neutralised(self):
        # Several messages interpolate remote bytes: a certificate name, an
        # HTTP body, a value out of a scanned host's JSON
        line = ScanFormatter().format(record(msg="body: \033[2J\033]0;x\007done"))
        self.assertNotIn("\033", line)
        self.assertIn("done", line)

    def test_a_traceback_still_spans_several_lines(self):
        # Our own formatted exception text, not remote input
        try:
            raise ValueError("boom")
        except ValueError:
            rec = record()
            rec.exc_info = sys.exc_info()
            line = ScanFormatter().format(rec)
        self.assertIn("\n", line)
        self.assertIn("ValueError", line)

    def test_columns_stay_aligned_once_styles_are_stripped(self):
        output.configure(output.ColorMode.ALWAYS, io.StringIO(), io.StringIO())
        set_target("10.0.0.1")
        warn = output.strip(ScanFormatter().format(record()))
        info = output.strip(ScanFormatter().format(record(level=logging.INFO)))
        self.assertEqual(warn.index("10.0.0.1"), info.index("10.0.0.1"))
        self.assertEqual(warn.index("network"), info.index("network"))


class StyleTests(unittest.TestCase):
    def setUp(self):
        output.configure(output.ColorMode.ALWAYS, io.StringIO(), io.StringIO())
        set_target("10.0.0.1")

    def tearDown(self):
        output.configure(output.ColorMode.NEVER)

    def test_a_warning_is_yellow_with_a_bold_target_and_cyan_tag(self):
        line = ScanFormatter().format(record())
        self.assertIn(esc("yellow"), line)
        self.assertIn(esc("bold"), line)
        self.assertIn(esc("cyan"), line)

    def test_an_info_line_is_wholly_dim(self):
        line = ScanFormatter().format(record(level=logging.INFO))
        self.assertIn(esc("dim"), line)
        self.assertNotIn(esc("bold"), line)
        self.assertNotIn(esc("cyan"), line)

    def test_an_error_is_red(self):
        self.assertIn(esc("red"), ScanFormatter().format(record(logging.ERROR)))

    def test_a_critical_is_red(self):
        self.assertIn(esc("red"), ScanFormatter().format(record(logging.CRITICAL)))

    def test_nothing_is_styled_on_a_redirected_stream(self):
        output.configure(output.ColorMode.NEVER)
        self.assertNotIn("\033", ScanFormatter().format(record()))


class ContextTests(unittest.IsolatedAsyncioTestCase):
    async def test_a_task_inherits_the_target_set_before_it(self):
        async def inner():
            return current_target.get()

        set_target("10.0.0.9")
        self.assertEqual(await asyncio.create_task(inner()), "10.0.0.9")

    async def test_sibling_tasks_do_not_see_each_others_target(self):
        async def work(name):
            set_target(name)
            await asyncio.sleep(0)
            return current_target.get()

        self.assertEqual(await asyncio.gather(work("a"), work("b")), ["a", "b"])

    def test_a_worker_thread_sets_its_own_target(self):
        # nbumap scans on a thread pool, and a fresh thread starts with an
        # empty context rather than a copy of the submitter's
        def work(name):
            set_target(name)
            return current_target.get()

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(list(pool.map(work, ["a", "b"])), ["a", "b"])

    def test_the_target_defaults_to_empty(self):
        self.assertEqual(current_target.get(), "")


class TagWidthTests(unittest.TestCase):
    def test_every_project_tag_fits_its_column(self):
        """
        An overflowing tag shifts the message, so a tool whose every module
        overflows gets no alignment at all -- which was the point of columns.
        """
        packages = (
            "GetConfigInfos",
            "utils",
            "PreAuthCartography",
            "ListUsersInfoFromDB",
        )
        tags = set()
        for package in packages:
            for file in (pathlib.Path(__file__).resolve().parent.parent / package).glob(
                "*.py"
            ):
                text = file.read_text()
                if re.search(r"^log = logging\.getLogger\(", text, re.M):
                    match = re.search(
                        r'^log = logging\.getLogger\("([^"]+)"\)', text, re.M
                    )
                    tags.add(match.group(1) if match else file.stem)
        self.assertTrue(tags)
        too_long = sorted(t for t in tags if len(t) > TAG_WIDTH)
        self.assertEqual(too_long, [], f"tags wider than TAG_WIDTH={TAG_WIDTH}")


class SetupTests(unittest.TestCase):
    def tearDown(self):
        root = logging.getLogger()
        for handler in [h for h in root.handlers if hasattr(h, "_nbu_handler")]:
            root.removeHandler(handler)

    def test_calling_setup_twice_leaves_one_handler(self):
        # Asserted as an invariant rather than a delta: another test may run
        # a tool's main() in-process and leave a handler of ours behind, and
        # a second call has to replace it rather than stack on it
        root = logging.getLogger()
        setup_logging(io.StringIO())
        setup_logging(io.StringIO())
        ours = [h for h in root.handlers if hasattr(h, "_nbu_handler")]
        self.assertEqual(len(ours), 1)

    def test_the_handler_formats_with_the_column_formatter(self):
        stream = io.StringIO()
        setup_logging(stream)
        set_target("10.0.0.3")
        logging.getLogger("utils.network").warning("unreachable")
        self.assertRegex(stream.getvalue(), r"WARNING\s+10\.0\.0\.3\s+network\s+")


class TagSourceTests(unittest.IsolatedAsyncioTestCase):
    """
    Five of the scan lifecycle's log calls live in the base class, so a
    plain module logger would tag them all `generic` and say nothing about
    which scan is speaking.
    """

    async def test_a_base_class_line_is_tagged_with_the_concrete_scanner(self):
        scanner = TestVxssConfig(host="198.51.100.1", timeout=0.1)
        scanner.scanners = [scanner]
        with self.assertLogs(level=logging.INFO) as caught:
            await scanner.run()
        names = {r.name for r in caught.records}
        self.assertIn("GetConfigInfos.vxss", names)
        self.assertNotIn("GetConfigInfos.generic", names)

    async def test_a_socket_line_is_tagged_with_its_module(self):
        # 198.51.100.0/24 is reserved for documentation: nothing answers
        sock = NBUSocket("198.51.100.1", 1556, timeout=0.1)
        with (
            self.assertLogs(level=logging.INFO) as caught,
            contextlib.suppress(OSError),
        ):
            await sock.connect()
        self.assertIn("utils.network", {r.name for r in caught.records})


class MessageTests(unittest.IsolatedAsyncioTestCase):
    def test_no_message_still_carries_a_bracketed_tag(self):
        pattern = re.compile(
            r'(?:logging|self\.log|log|logger)\.(?:debug|info|warning|error)\(\s*"\['
        )
        offenders = sorted(
            f"{file}:{len(pattern.findall(text))}"
            for path in ("GetConfigInfos", "utils")
            for file in pathlib.Path(path).glob("*.py")
            if pattern.search(text := file.read_text())
        )
        self.assertEqual(offenders, [], "a log message still starts with a [Tag]")

    async def test_a_connection_failure_names_the_port_not_the_host(self):
        # The target column carries the host, so repeating it wastes the
        # width the message needs; the port is not in the column and stays
        sock = NBUSocket("198.51.100.1", 1556, timeout=0.1)
        with (
            self.assertLogs(level=logging.INFO) as caught,
            contextlib.suppress(OSError),
        ):
            await sock.connect()
        # Asserted on our format string, not the interpolated line: the text
        # Python puts in OSError names the host itself ("Connect call failed
        # ('198.51.100.1', 1556)") and which errno comes back depends on the
        # host running the test
        template = caught.records[0].msg
        self.assertIn("port %d", template)
        self.assertNotIn("%s:%d", template)


if __name__ == "__main__":
    unittest.main()
