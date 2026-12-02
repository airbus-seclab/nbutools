import unittest

from PreAuthCartography.plotNetbackup import generate_dotgraph


class PlotTests(unittest.TestCase):
    def test_links_preserve_known_primary_and_its_version(self):
        source = generate_dotgraph(
            [
                "client1;Client;820000;primary;up",
                "primary;Primary Server;820000;-;up",
                "client2;Client;820000;primary;up",
            ]
        ).source

        self.assertEqual(source.count('label="primary|'), 1)
        self.assertIn('label="primary|Primary Server"', source)
        self.assertEqual(source.count("primary:s -> primary:s"), 1)
        self.assertIn("client1 -> primary", source)
        self.assertIn("client2 -> primary", source)

    def test_shared_unlisted_primary_is_created_once(self):
        source = generate_dotgraph(
            [
                "client1;Client;820000;primary;up",
                "client2;Client;820000;primary;up",
            ]
        ).source

        self.assertEqual(source.count('label="primary|Unknown"'), 1)
        self.assertIn("client1 -> primary", source)
        self.assertIn("client2 -> primary", source)

    def test_csv_component_types_keep_their_case(self):
        graph = generate_dotgraph(["primary;Primary Server;10.5;primary;up\n"])

        self.assertIn("Primary Server", graph.source)

    def test_unknown_modern_version_uses_fallback_color(self):
        graph = generate_dotgraph(["client;Client;10500000;primary;up"])

        self.assertIn("fontcolor=gray", graph.source)

    def test_unknown_master_does_not_create_phantom_node(self):
        graph = generate_dotgraph(["client;Client;10500000;Unknown;up"])

        self.assertNotIn('"Unknown"', graph.source)

    def test_malformed_csv_is_rejected_with_line_number(self):
        with self.assertRaisesRegex(ValueError, "line 1"):
            generate_dotgraph(["missing;fields"])
