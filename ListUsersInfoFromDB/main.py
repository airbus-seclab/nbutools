#!/usr/bin/python3
import argparse
import logging

from GetConfigInfos import output
from utils import logfmt
from utils.version import __version__

from .NBDBDBAPwdRetriever import NBDBDBAPwdRetriever
from .NBDBSybaseConnector import NBDBSybaseConnector
from .ParseFilesHelper import ParseFilesHelper

# An explicit name: __name__ here is ListUsersInfoFromDB.main, which would tag
# these lines with the unhelpful `main`
log = logging.getLogger("nbudbdump")

HASHCAT_SIGNATURE = "$sqlanywhere17$"


def format_password_hash(username, password_hash, output_format="hashcat"):
    """Render an NBDB password verifier without altering its username input."""
    username = str(username).rstrip()
    password_hash = bytes(password_hash)

    if output_format == "human":
        return f"Username: {username}\tHash: {password_hash.hex()}"

    if not username or len(username.encode("utf-8")) > 64 or "*" in username:
        raise ValueError("username is not representable in hashcat mode 29990")
    if len(password_hash) != 37 or password_hash[0] != 1:
        raise ValueError("unsupported SQL Anywhere password verifier")

    return f"{HASHCAT_SIGNATURE}*{username}*{password_hash.hex()}"


def parse_args():
    parser = argparse.ArgumentParser(
        description="Purpose: Retrieve DBA pwd of NBDB.db and get User Infos"
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument(
        "-k",
        "--yekcnedwssap_file_path",
        help=".yekcnedwssap file path (example: /usr/openv/var/global/.yekcnedwssap)",
        required=True,
    )
    parser.add_argument(
        "-p",
        "--vxdbmsconf_file_path",
        help="vxdbms.conf file path (example: /usr/openv/db/data/vxdbms.conf)",
        required=True,
    )
    parser.add_argument(
        "-j",
        "--jconn4_file_path",
        help="deprecated compatibility option; FreeTDS does not use this JAR",
    )
    parser.add_argument(
        "--host",
        "-H",
        help="IP address of the host where the NBDB Sybase Server is running",
        required=True,
    )
    parser.add_argument(
        "--port",
        type=int,
        default=13785,
        help="Port where the NBDB Sybase Server is running (default: 13785)",
    )
    parser.add_argument(
        "--proxy",
        metavar="HOST:PORT",
        help="deprecated jConnect option; use TCP forwarding or a transparent proxy",
    )
    parser.add_argument(
        "--format",
        choices=("hashcat", "human"),
        default="hashcat",
        help="Output format (default: hashcat mode 29990)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        help="Run in verbose mode",
        action="store_true",
        default=False,
    )
    parser.add_argument(
        "--color",
        help="Colorize the diagnostic output (default: only on a terminal)",
        choices=[e.value for e in output.ColorMode],
        default=output.ColorMode.AUTO.value,
    )
    parser.add_argument(
        "-c",
        "--no-color",
        help="Disable colors, same as --color never",
        dest="color",
        action="store_const",
        const=output.ColorMode.NEVER.value,
    )

    return parser.parse_args()


def main():
    args = parse_args()

    # Start by setting up logging. This tool logs through named loggers, which
    # unlike the module-level logging.info() do not bootstrap the root logger,
    # so without this its records would reach logging.lastResort: everything
    # below WARNING dropped and the rest stripped of its level.
    output.configure(output.ColorMode(args.color))
    logfmt.setup_logging()
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    else:
        logging.getLogger().setLevel(logging.INFO)

    # One host for the whole run, so it is named once here
    logfmt.set_target(args.host)

    filehlpr = ParseFilesHelper(
        args.yekcnedwssap_file_path,
        args.vxdbmsconf_file_path,
    )
    key = filehlpr.find_current_encryptionkey()
    pwd = filehlpr.find_current_VXDBMS_NB_PASSWORD()

    if not key or not pwd:
        log.error("Unable to retrieve the database encryption key or password")
        return 1

    pwd_retriever = NBDBDBAPwdRetriever(key)
    dbapwd = pwd_retriever.decrypt_nbdb_dba_password(pwd)

    nbdbcntr = NBDBSybaseConnector(
        dbapwd.decode("ascii"),
        args.host,
        args.port,
        args.jconn4_file_path,
        proxy=args.proxy,
    )
    if nbdbcntr.con is None:
        return 1

    try:
        curs = nbdbcntr.get_username_and_hashedpwd_from_ndbd()
        if curs is None:
            return 1
        for u, p in curs:
            if p is not None:
                try:
                    print(format_password_hash(u, p, args.format))
                except ValueError as exc:
                    log.warning("Skipping user %r: %s", u, exc)
    finally:
        nbdbcntr.con.close()

    return 0


if __name__ == "__main__":
    main()
