import unittest

from GetConfigInfos.api import GetApiInfo


class ApiOutputTests(unittest.TestCase):
    def test_allowing_insecure_hosts_disables_secure_communications(self):
        scanner = GetApiInfo("host")
        scanner.api_info = {
            "security": {"properties": {"allowInsecureBackLevelHost": True}}
        }

        self.assertIn("secure communications    Disabled", scanner._text())

    def test_partial_properties_response_can_be_rendered(self):
        scanner = GetApiInfo("host")
        scanner.api_info = {"security": {"properties": {"unrelated": True}}}

        self.assertEqual(scanner._text(), "")
