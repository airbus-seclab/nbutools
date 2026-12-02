import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PreAuthCartography.main import NetbackupInfra, main


class OfflineMapTests(unittest.TestCase):
    def test_csv_alias_cannot_overwrite_input_report(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory, "report.json")
            source.write_text("{}")
            output = Path(directory, "inventory.csv")
            output.symlink_to(source)
            argv = ["nbumap", "--from-json", str(source), "-o", str(output)]
            with (
                patch("sys.argv", argv),
                patch("sys.stderr"),
                self.assertRaises(SystemExit) as error,
            ):
                main()
            self.assertEqual(error.exception.code, 2)
            self.assertEqual(source.read_text(), "{}")

    def test_plot_keeps_dots_in_output_path(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory, "reports.v2/inventory.prod.png")
            infra = NetbackupInfra([], "inventory.csv", plot=str(output))
            with patch("graphviz.Digraph.pipe", return_value=b"image"):
                infra.plotter()
            self.assertEqual(output.read_bytes(), b"image")

    def test_csv_and_png_cannot_share_new_path(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory, "report.json")
            source.write_text("{}")
            output = Path(directory, "map.png")
            argv = ["nbumap", "--from-json", str(source), "-o", str(output)]
            with (
                patch("sys.argv", argv + ["--plot", str(output.with_suffix(""))]),
                patch("sys.stderr"),
                self.assertRaises(SystemExit) as error,
            ):
                main()
            self.assertEqual(error.exception.code, 2)
            self.assertFalse(output.exists())

    def test_gnmap_filters_exact_port_state_and_protocol(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory, "hosts.gnmap")
            target = Path(directory, "map.csv")
            source.write_text(
                "# Nmap\nHost: 192.0.2.1 ()\tStatus: Up\n"
                "Host: 192.0.2.1 ()\tPorts: 80/open/tcp/////, 1556/open/tcp/////\n"
                "Host: 192.0.2.2 ()\tPorts: 1556/closed/tcp/////\n"
                "Host: 192.0.2.3 ()\tPorts: 1556/filtered/tcp/////, "
                "1556/open/udp/////\n",
                encoding="utf-8",
            )
            argv = ["nbumap", "--from-gnmap", str(source), "-o", str(target)]
            with (
                patch("sys.argv", argv + ["--plot", "", "-q"]),
                patch.object(NetbackupInfra, "run", side_effect=AssertionError),
            ):
                self.assertEqual(main(), 0)
            self.assertEqual(
                target.read_text(), "192.0.2.1;Unknown;Unknown;Unknown;Unknown"
            )

    def test_import_uses_only_saved_hosts_and_replaces_cached_csv(self):
        report = {
            "client": {
                "pbx": {"guessed_role": "Client"},
                "vnetd": {"version": "820000", "primary-server": "primary"},
            },
            "other": {},
        }
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory, "report.json")
            target = Path(directory, "map.csv")
            source.write_text(json.dumps(report), encoding="utf-8")
            target.write_text("stale;Unknown;Unknown;Unknown;down", encoding="utf-8")
            argv = ["nbumap", "--from-json", str(source), "-o", str(target)]
            with (
                patch("sys.argv", argv + ["--plot", "", "-q"]),
                patch.object(NetbackupInfra, "run", side_effect=AssertionError),
            ):
                self.assertEqual(main(), 0)
            self.assertEqual(
                target.read_text(encoding="utf-8").splitlines(),
                [
                    "client;Client;820000;primary;Unknown",
                    "other;Unknown;Unknown;Unknown;Unknown",
                ],
            )
