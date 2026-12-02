#!/usr/bin/python3
import logging
import os

import pymssql

log = logging.getLogger("sybase")


class NBDBSybaseConnector:
    """Connect to the NetBackup SQL Anywhere database through FreeTDS."""

    def __init__(self, password, host, port, jconn4_file_path=None, proxy=None):
        self.con = None
        if proxy:
            log.error(
                "--proxy is not supported by the FreeTDS backend; "
                "use a TCP forward or a transparent proxy wrapper"
            )
            return

        # SQL Anywhere requires TDS 5.0 and the database name in the login
        # packet. pymssql does not expose ASA_DATABASE as a connect argument.
        previous = {name: os.environ.get(name) for name in ("TDSVER", "ASA_DATABASE")}
        os.environ["TDSVER"] = "5.0"
        os.environ["ASA_DATABASE"] = "NBDB"
        try:
            self.con = pymssql.connect(
                server=host,
                port=port,
                user="dba",
                password=password,
                login_timeout=10,
                timeout=30,
                # pymssql's default SQL Server session prologue contains
                # statements SQL Anywhere does not accept.
                conn_properties="",
            )
            log.debug(
                "Connection to NBDB on %s:%s through FreeTDS succeeded",
                host,
                port,
            )
        except pymssql.Error as exc:
            log.error("Failed to authenticate on host %s: %s", host, exc)
        finally:
            for name, value in previous.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

    def exec_sql(self, query):
        if self.con is None:
            return None
        curs = self.con.cursor()
        try:
            curs.execute(query)
            return curs.fetchall()
        except pymssql.Error as exc:
            log.error("Database query failed: %s", exc)
            return None
        finally:
            curs.close()

    def get_username_and_hashedpwd_from_ndbd(self):
        if self.con is None:
            log.error("Connection failed")
            return None

        query = """SELECT users.user_name, pwd.password
                   FROM SYS.SYSUSERPASSWORD as pwd
                   INNER JOIN SYS.SYSUSER as users
                   ON users.user_id=pwd.user_id"""
        log.debug(
            "Executing SQL query '%s'", query.replace("\n", " ").replace("  ", "")
        )
        return self.exec_sql(query)
