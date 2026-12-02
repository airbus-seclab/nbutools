import unittest
from unittest.mock import MagicMock, patch

from ListUsersInfoFromDB.NBDBSybaseConnector import NBDBSybaseConnector


class DatabaseConnectorTests(unittest.TestCase):
    def test_query_cursor_is_always_closed(self):
        connector = object.__new__(NBDBSybaseConnector)
        connector.con = MagicMock()
        cursor = connector.con.cursor.return_value
        cursor.fetchall.return_value = [("user", b"hash")]

        self.assertEqual(connector.exec_sql("SELECT 1"), [("user", b"hash")])

        cursor.close.assert_called_once()

    @patch("ListUsersInfoFromDB.NBDBSybaseConnector.pymssql.connect")
    def test_connects_with_sql_anywhere_freetds_settings(self, connect):
        NBDBSybaseConnector("secret", "db.example", 13785)

        connect.assert_called_once_with(
            server="db.example",
            port=13785,
            user="dba",
            password="secret",
            login_timeout=10,
            timeout=30,
            conn_properties="",
        )

    @patch("ListUsersInfoFromDB.NBDBSybaseConnector.pymssql.connect")
    def test_proxy_is_rejected(self, connect):
        connector = NBDBSybaseConnector(
            "secret", "db.example", 13785, proxy="proxy.example:8080"
        )

        self.assertIsNone(connector.con)
        connect.assert_not_called()
