import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from ListUsersInfoFromDB import main


class DatabaseCliTests(unittest.TestCase):
    def arguments(self):
        return SimpleNamespace(
            verbose=False,
            yekcnedwssap_file_path="key",
            vxdbmsconf_file_path="config",
            host="db.example",
            port=13785,
            jconn4_file_path="jconn4.jar",
            proxy=None,
            format="hashcat",
            color="never",
        )

    def test_hashcat_format_matches_mode_29990(self):
        blob = bytes.fromhex(
            "0196e9495fcc9febb411ce9de8df8c8a3de8bf06de039c87ae9665d2888de2d6d4f7bd7ec3"
        )

        self.assertEqual(
            main.format_password_hash("ExampleUser", blob),
            "$sqlanywhere17$*ExampleUser*"
            "0196e9495fcc9febb411ce9de8df8c8a3de8bf06de039c87ae9665d2888de2d6d4f7bd7ec3",
        )

    def test_hashcat_format_rejects_an_unsupported_blob(self):
        with self.assertRaisesRegex(ValueError, "unsupported"):
            main.format_password_hash("ExampleUser", b"not-a-verifier")

    def test_human_format_remains_available(self):
        self.assertEqual(
            main.format_password_hash("user ", b"\x01\x02", "human"),
            "Username: user\tHash: 0102",
        )

    @patch("ListUsersInfoFromDB.main.NBDBSybaseConnector")
    @patch("ListUsersInfoFromDB.main.NBDBDBAPwdRetriever")
    @patch("ListUsersInfoFromDB.main.ParseFilesHelper")
    @patch("ListUsersInfoFromDB.main.parse_args")
    def test_connection_failure_returns_nonzero(
        self, parse_args, file_helper, password_retriever, connector
    ):
        parse_args.return_value = self.arguments()
        file_helper.return_value.find_current_encryptionkey.return_value = "00"
        file_helper.return_value.find_current_VXDBMS_NB_PASSWORD.return_value = "00"
        password_retriever.return_value.decrypt_nbdb_dba_password.return_value = b"pw"
        connector.return_value.con = None

        self.assertEqual(main.main(), 1)

    @patch("ListUsersInfoFromDB.main.NBDBSybaseConnector")
    @patch("ListUsersInfoFromDB.main.NBDBDBAPwdRetriever")
    @patch("ListUsersInfoFromDB.main.ParseFilesHelper")
    @patch("ListUsersInfoFromDB.main.parse_args")
    def test_query_failure_returns_nonzero_and_closes_connection(
        self, parse_args, file_helper, password_retriever, connector
    ):
        parse_args.return_value = self.arguments()
        file_helper.return_value.find_current_encryptionkey.return_value = "00"
        file_helper.return_value.find_current_VXDBMS_NB_PASSWORD.return_value = "00"
        password_retriever.return_value.decrypt_nbdb_dba_password.return_value = b"pw"
        connection = MagicMock()
        connector.return_value.con = connection
        connector.return_value.get_username_and_hashedpwd_from_ndbd.return_value = None

        self.assertEqual(main.main(), 1)
        connection.close.assert_called_once()
