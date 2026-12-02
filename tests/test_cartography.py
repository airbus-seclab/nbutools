import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from GetConfigInfos.common import NbuComponentType
from PreAuthCartography.main import NetbackupInfra, NetbackupServer


class CartographyTests(unittest.TestCase):
    def test_hosts_are_scanned_in_parallel_with_bounded_workers(self):
        active = 0
        peak = 0
        lock = threading.Lock()

        def fake_scan(server):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.02)
            with lock:
                active -= 1
            return [NbuComponentType.CLIENT, "1", "Unknown", "up"]

        with tempfile.TemporaryDirectory() as directory:
            infra = NetbackupInfra(
                ["one", "two", "three"],
                Path(directory, "map.csv"),
                noout=True,
                jobs=2,
            )
            with patch.object(infra, "scan", side_effect=fake_scan):
                infra.run()

        self.assertEqual(peak, 2)
        self.assertEqual(set(infra.servers_scanned), {"one", "two", "three"})

    def test_existing_output_is_only_loaded_with_resume(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory, "map.csv")
            output.write_text("stale;Client;1;Unknown;up", encoding="utf-8")
            result = [NbuComponentType.CLIENT, "2", "Unknown", "up"]

            fresh = NetbackupInfra(["fresh"], output, noout=True, jobs=1)
            with patch.object(fresh, "scan", return_value=result):
                fresh.run()
            self.assertEqual(set(fresh.servers_scanned), {"fresh"})

            output.write_text("stale;Client;1;Unknown;up", encoding="utf-8")
            resumed = NetbackupInfra(
                ["stale", "fresh"], output, noout=True, jobs=1, resume=True
            )
            with patch.object(resumed, "scan", return_value=result) as scan:
                resumed.run()
            scan.assert_called_once_with("fresh")
            self.assertEqual(set(resumed.servers_scanned), {"stale", "fresh"})

    def test_resume_rejects_malformed_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory, "map.csv")
            output.write_text("missing;columns", encoding="utf-8")
            infra = NetbackupInfra([], output, noout=True, resume=True)

            with self.assertRaisesRegex(ValueError, "line 1"):
                infra.run()

    def test_discovered_primary_is_added_to_parallel_queue(self):
        results = {
            "client": [NbuComponentType.CLIENT, "1", "primary", "up"],
            "primary": [NbuComponentType.PRIMARY, "1", "primary", "up"],
        }
        with tempfile.TemporaryDirectory() as directory:
            infra = NetbackupInfra(
                ["client"], Path(directory, "map.csv"), noout=True, jobs=2
            )
            with patch.object(infra, "scan", side_effect=results.__getitem__):
                infra.run()

        self.assertEqual(set(infra.servers_scanned), {"client", "primary"})

    @patch("PreAuthCartography.main.requests.get")
    def test_opscenter_version_uses_configured_timeout(self, get):
        response = MagicMock()
        response.text = '<div class="productname"><span>OpsCenter 10.1.1</span></div>'
        get.return_value = response

        version = NetbackupServer("ops.example", timeout=3.5).get_ops_version()

        self.assertEqual(version, "10110000")
        get.assert_called_once_with(
            "https://ops.example/opscenter", verify=False, timeout=3.5
        )
        response.raise_for_status.assert_called_once()

    @patch("PreAuthCartography.main.requests.get")
    def test_opscenter_network_error_returns_unknown(self, get):
        get.side_effect = requests.Timeout("timed out")

        version = NetbackupServer("ops.example", timeout=1).get_ops_version()

        self.assertEqual(version, "Unknown")
