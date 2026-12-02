"""
The three tools share one log format.

These run the tools as subprocesses on purpose. A named logger does not
bootstrap the root logger the way the module-level logging.info() does, so a
tool that never configures logging sends its records to logging.lastResort:
everything below WARNING is dropped and what survives arrives without its
level. assertLogs would hide exactly that, since it attaches a root handler
of its own.

127.0.0.1 refuses the connections instantly, so a whole scan finishes in a
fraction of a second rather than waiting out a timeout per probe.
"""

import os
import pathlib
import subprocess
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

# nbudbdump's required inputs, pointed at files that do not exist: it reaches
# three ERROR lines without touching a network or a database
MISSING = ("-k", "/nonexistent/a", "-p", "/nonexistent/b", "-j", "/nonexistent/c")


def tags(stderr: str) -> set[str]:
    """
    The origin column of every log line, which is its third field
    """
    return {
        fields[2]
        for line in stderr.splitlines()
        if len(fields := line.split()) >= 4 and fields[0].isupper()
    }


def run_tool(module, *args):
    return subprocess.run(
        [sys.executable, "-m", module, *args],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        timeout=120,
        env={**os.environ, "NO_COLOR": "1"},
    )


class NbudbdumpTests(unittest.TestCase):
    def setUp(self):
        self.result = run_tool(
            "ListUsersInfoFromDB.main", *MISSING, "--host", "10.255.255.1"
        )

    def test_it_still_reports_its_errors(self):
        self.assertIn("ERROR", self.result.stderr)
        self.assertIn("Unable to retrieve the database", self.result.stderr)

    def test_its_lines_carry_a_module_tag_not_root(self):
        # Asserted on the tag column itself: the new format emits no colons
        # in its prefix, so looking for ":root:" could never fail
        self.assertEqual(tags(self.result.stderr), {"files", "nbudbdump"})

    def test_it_fills_the_target_column(self):
        self.assertIn("10.255.255.1", self.result.stderr)


class NbumapTests(unittest.TestCase):
    def setUp(self):
        self.result = run_tool(
            "PreAuthCartography.main", "-v", "-t", "1", "-j", "1", "127.0.0.1"
        )

    def test_it_still_emits_info_lines_with_a_level(self):
        self.assertIn("INFO", self.result.stderr)

    def test_its_lines_carry_a_tag_not_root(self):
        observed = tags(self.result.stderr)
        self.assertIn("nbumap", observed)
        self.assertNotIn("root", observed)

    def test_it_fills_the_target_column_from_a_worker_thread(self):
        # The scan runs on a ThreadPoolExecutor, and a fresh thread starts
        # with an empty context rather than a copy of the submitter's
        lines = [
            line
            for line in self.result.stderr.splitlines()
            if "Starting pbx scan" in line or "pbx" in line.split()[2:3]
        ]
        self.assertTrue(lines, self.result.stderr[:400])
        self.assertTrue(
            all("127.0.0.1" in line for line in lines),
            "\n".join(lines[:5]),
        )


class ColourFlagTests(unittest.TestCase):
    def test_both_tools_accept_the_colour_flags(self):
        for module in ("PreAuthCartography.main", "ListUsersInfoFromDB.main"):
            with self.subTest(module=module):
                help_text = run_tool(module, "--help").stdout
                self.assertIn("--no-color", help_text)
                self.assertIn("--color", help_text)


if __name__ == "__main__":
    unittest.main()
