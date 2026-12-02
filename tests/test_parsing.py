import tempfile
import unittest
from pathlib import Path

from ListUsersInfoFromDB.ParseFilesHelper import ParseFilesHelper


class ConfigurationParsingTests(unittest.TestCase):
    def test_password_parser_accepts_common_line_endings(self):
        variants = (
            "VXDBMS_NB_PASSWORD: secret;\n",
            "VXDBMS_NB_PASSWORD:secret;\r\n",
            "VXDBMS_NB_PASSWORD : secret\n",
            "VXDBMS_NB_PASSWORD=secret\n",
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "vxdbms.conf")
            helper = ParseFilesHelper("unused", path)
            for contents in variants:
                with self.subTest(contents=contents):
                    path.write_text(contents, encoding="utf-8")
                    self.assertEqual(helper.find_current_VXDBMS_NB_PASSWORD(), "secret")

    def test_password_parser_accepts_algorithm_qualified_format(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "vxdbms.conf")
            path.write_text(
                "VXDBMS_NB_PASSWORD = AES-256-CTR:encrypted/TAG:key-tag;\n",
                encoding="utf-8",
            )
            helper = ParseFilesHelper("unused", path)
            self.assertEqual(
                helper.find_current_VXDBMS_NB_PASSWORD(),
                "encrypted",
            )

    def test_password_parser_ignores_comments_and_similar_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "vxdbms.conf")
            path.write_text(
                "# VXDBMS_NB_PASSWORD: wrong;\nVXDBMS_NB_PASSWORD_OLD: wrong;\n",
                encoding="utf-8",
            )
            helper = ParseFilesHelper("unused", path)
            self.assertIsNone(helper.find_current_VXDBMS_NB_PASSWORD())
