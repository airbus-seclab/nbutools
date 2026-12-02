import unittest

from GetConfigInfos.common import (
    NbuComponentType,
    format_nbu_version,
    nbu_version_key,
)


class FormatNbuVersionTests(unittest.TestCase):
    def test_netbackup_two_segment_code(self):
        self.assertEqual(format_nbu_version("900000"), "9.0 ( 900000 )")
        self.assertEqual(format_nbu_version("1110000"), "11.1 ( 1110000 )")
        self.assertEqual(format_nbu_version("820000"), "8.2 ( 820000 )")

    def test_netbackup_three_segment_code(self):
        self.assertEqual(format_nbu_version("812000"), "8.1.2 ( 812000 )")

    def test_opscenter_uses_its_own_decoder(self):
        self.assertEqual(
            format_nbu_version("10110000", NbuComponentType.OPSCENTER),
            "10.1.1 ( 10110000 )",
        )
        self.assertEqual(
            format_nbu_version("900000", NbuComponentType.OPSCENTER),
            "9.0 ( 900000 )",
        )

    def test_netbackup_decoder_rejects_opscenter_shaped_code(self):
        # An 8-digit code is out of the NetBackup domain: show it raw rather
        # than mis-decode the major number (105.0).
        self.assertEqual(format_nbu_version("10500000"), "10500000")

    def test_unknown_and_already_human_values_pass_through(self):
        self.assertEqual(format_nbu_version("Unknown"), "Unknown")
        self.assertEqual(format_nbu_version(None), "Unknown")
        self.assertEqual(format_nbu_version("10.5"), "10.5")

    def test_the_api_spelling_keeps_only_the_number(self):
        # The REST API answers "NetBackup_11.1.0.2" where vnetd reports a
        # packed code, and the header already says the word NetBackup
        self.assertEqual(format_nbu_version("NetBackup_11.1.0.2"), "11.1.0.2")


class NbuVersionKeyTests(unittest.TestCase):
    def test_key_is_major_minor(self):
        self.assertEqual(nbu_version_key("1110000"), "11.1")
        self.assertEqual(nbu_version_key("900000"), "9.0")

    def test_maintenance_release_shares_its_minor_key(self):
        # 10.1.1 -> '1011000' must colour like 10.1, not fall back to gray.
        self.assertEqual(nbu_version_key("1011000"), "10.1")

    def test_opscenter_key(self):
        self.assertEqual(
            nbu_version_key("10110000", NbuComponentType.OPSCENTER), "10.1"
        )

    def test_already_dotted_value(self):
        self.assertEqual(nbu_version_key("10.5"), "10.5")

    def test_the_api_spelling_is_keyed_on_its_number(self):
        self.assertEqual(nbu_version_key("NetBackup_11.1.0.2"), "11.1")

    def test_undecodable_values_return_none(self):
        self.assertIsNone(nbu_version_key("Unknown"))
        self.assertIsNone(nbu_version_key("-"))
        self.assertIsNone(nbu_version_key(None))


class ResolveVersionColorTests(unittest.TestCase):
    def setUp(self):
        from PreAuthCartography.plotNetbackup import resolve_version_color

        self.resolve = resolve_version_color

    def test_catalogued_version(self):
        self.assertEqual(self.resolve("1110000"), "darkgreen")  # 11.1

    def test_maintenance_release_shares_minor_color(self):
        self.assertEqual(self.resolve("1011000"), "yellowgreen")  # 10.1.1 -> 10.1

    def test_newer_than_catalogue_uses_newest_color(self):
        self.assertEqual(self.resolve("1120000"), "darkgreen")  # 11.2
        self.assertEqual(self.resolve("1200000"), "darkgreen")  # 12.0

    def test_older_than_catalogue_uses_oldest_color(self):
        self.assertEqual(self.resolve("700000"), "firebrick4")  # 7.0

    def test_undecodable_is_default_color(self):
        self.assertEqual(self.resolve("Unknown"), "gray")
        self.assertEqual(self.resolve("10500000"), "gray")  # invalid 8-digit NBU


if __name__ == "__main__":
    unittest.main()
