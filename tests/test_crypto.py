import unittest

from ListUsersInfoFromDB.NBDBDBAPwdRetriever import NBDBDBAPwdRetriever


class PasswordDecryptionTests(unittest.TestCase):
    def test_known_netbackup_password_vector(self):
        encrypted = "a18a56ec761ad234ba1549712ba53c4ada3228badb5f"
        key = "d2a3ee736aafa29bf997f1c355c8b2da279fb00ca879997bc69d31acc2bb9f23"

        password = NBDBDBAPwdRetriever(key).decrypt_nbdb_dba_password(encrypted)

        self.assertEqual(password, b"aaaaaa")
