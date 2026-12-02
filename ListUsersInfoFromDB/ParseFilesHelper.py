#!/usr/bin/python3
import codecs
import logging

log = logging.getLogger("files")


class ParseFilesHelper:
    """ParseFilesHelper"""

    def __init__(self, yekcnedwssap_filepath, vxdbms_filepath):
        self.RECORD_LEN = 268
        self.KEY_OFF = 0x89
        self.TAG_OFF = 0x08
        self.yekcnedwssap = yekcnedwssap_filepath
        self.vxdbmsconf = vxdbms_filepath

    def find_current_encryptionkey(self):
        try:
            with open(self.yekcnedwssap, "rb") as f:
                with open(self.vxdbmsconf) as conf:
                    yekcnedwssapbytes = f.read()
                    if len(yekcnedwssapbytes) % self.RECORD_LEN != 0:
                        log.error(
                            "Wrong encryption key file format (%s): unexpected length",
                            self.yekcnedwssap,
                        )
                        return None

                    confstr = conf.read()
                    records = {}
                    for i in range(int(len(yekcnedwssapbytes) / self.RECORD_LEN)):
                        raw = yekcnedwssapbytes[
                            i * self.RECORD_LEN : i * self.RECORD_LEN
                            + self.RECORD_LEN
                            - 1
                        ]
                        tag = codecs.encode(
                            raw[self.TAG_OFF : self.KEY_OFF - 1].rstrip(b"\x00"), "hex"
                        ).decode()
                        key = codecs.encode(
                            raw[self.KEY_OFF :].rstrip(b"\x00"), "hex"
                        ).decode()
                        records[tag] = key

                for i in records:
                    if i in confstr:
                        log.debug("TAG found. corresponding key: %s", records[i])
                        return records[i]

                log.error(
                    "No TAG found in configuration file %s and encryption key file %s",
                    self.vxdbmsconf,
                    self.yekcnedwssap,
                )
                return None
        except (FileNotFoundError, UnicodeDecodeError) as e:
            log.error("File not found or with wrong format, parsing aborted: %s", e)
            return None

    def find_current_VXDBMS_NB_PASSWORD(self):
        try:
            with open(self.vxdbmsconf) as f:
                vxdbmsconf = f.readlines()
                for line in vxdbmsconf:
                    stripped = line.strip()
                    if stripped.startswith("#"):
                        continue

                    # Older releases use ``KEY: value``. Recent NetBackup
                    # releases use
                    # ``KEY=AES-256-CTR:<ciphertext>/TAG:<key-tag>``.
                    separator = "=" if "=" in stripped else ":"
                    key, found, value = stripped.partition(separator)
                    if key.strip() != "VXDBMS_NB_PASSWORD" or not found:
                        continue

                    value = value.removesuffix(";").strip()
                    if value.startswith("AES-256-CTR:"):
                        fields = value.split(":")
                        if len(fields) >= 2:
                            return fields[1].removesuffix("/TAG").strip()
                        return None
                    return value
                return None
        except (FileNotFoundError, UnicodeDecodeError) as e:
            log.error("Unable to parse configuration file %s: %s", self.vxdbmsconf, e)
            return None


def test(yekcnedwssap_path, vxdbmsconf_path):
    filehlpr = ParseFilesHelper(yekcnedwssap_path, vxdbmsconf_path)
    key = filehlpr.find_current_encryptionkey()
    pwd = filehlpr.find_current_VXDBMS_NB_PASSWORD()
    if key and pwd:
        print("Files have been parsed correctly:")
        print("- Pwd: " + pwd)
        print("- Key: " + key)


if __name__ == "__main__":
    test("tests/.yekcnedwssap", "tests/vxd.conf")
    test("tests/nofile", "tests/vxd.conf")
    test("tests/.yekcnedwssap", "tests/.yekcnedwssap")
    test("tests/vxd.conf", "tests/vxd.conf")
