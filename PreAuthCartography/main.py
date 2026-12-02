#!/usr/bin/python3
import argparse
import asyncio
import json
import logging
import re
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from io import StringIO
from itertools import combinations
from pathlib import Path

import requests
import urllib3
from lxml import etree
from tabulate import tabulate

from GetConfigInfos import output
from GetConfigInfos.common import NbuComponentType, ScanState
from GetConfigInfos.pbx import ListPbxExtensions
from GetConfigInfos.vnetd import GetVnetdInfo
from utils import logfmt
from utils.version import __version__

from .plotNetbackup import generate_dotgraph

# An explicit name: __name__ here is PreAuthCartography.main, which would tag
# these lines with the unhelpful `main`
log = logging.getLogger("nbumap")

urllib3.disable_warnings()


class NetbackupServer:
    def __init__(self, ip, timeout=10):
        self.ip = ip
        self.timeout = timeout

    def connect(self):
        self.vnetd = GetVnetdInfo(self.ip, timeout=self.timeout)
        asyncio.run(self.vnetd.run())
        return self.vnetd.state

    def get_version(self):
        try:
            version = self.vnetd.json()["vnetd"]["version"]
            log.info("Found version %s", version)
            return version
        except Exception:
            log.warning("Got no version information")
            return "Unknown"

    def get_ops_version(self):
        try:
            page = requests.get(
                "https://" + self.ip + "/opscenter",
                verify=False,
                timeout=self.timeout,
            )
            page.raise_for_status()
            tree = etree.parse(StringIO(page.text), parser=etree.HTMLParser())
            products = tree.xpath(
                "//*[contains(concat(' ', normalize-space(@class), ' '), "
                "' productname ')]"
            )
            for product in products:
                match = re.search(r"\b\d+(?:\.\d+)+\b", " ".join(product.itertext()))
                if match:
                    version = match.group().replace(".", "") + "0000"
                    break
            else:
                version = "Unknown"
        except (requests.RequestException, etree.Error, UnicodeError) as exc:
            log.warning("Failed to get OpsCenter version: %s", exc)
            return "Unknown"

        log.info("Found version %s", version)
        return version

    def get_master(self):
        try:
            master_server = self.vnetd.json()["vnetd"]["primary-server"]
            log.info("Found primary server %s", master_server)
        except (KeyError, RuntimeError, TypeError):
            log.info("Got no primary server information")
            return "Unknown"

        if master_server:
            return master_server
        else:
            log.warning("Unable to find master server")
            return "Unknown"

    def get_type(self):
        log.info("Starting pbx scan")
        pbx = ListPbxExtensions(self.ip, timeout=self.timeout)
        asyncio.run(pbx.run())
        return pbx.guess_role()

    def get_info(self):
        try:
            nature = self.get_type()
        except Exception as e:
            log.warning("Failed to guess role: %s", e)
            nature = NbuComponentType.UNKNOWN

        if nature == NbuComponentType.OPSCENTER:
            return [nature, self.get_ops_version(), "-", "-"]

        connect_error = self.connect()
        if connect_error != ScanState.SUCCESS:
            if not nature:
                return [NbuComponentType.UNKNOWN, "Unknown", "Unknown", "down"]
            else:
                return [nature, "Unknown", "Unknown", "down"]
        else:
            return [nature, self.get_version(), self.get_master(), "up"]


class NetbackupInfra:
    def __init__(
        self,
        servers,
        output,
        noout=False,
        plot="",
        timeout=10,
        jobs=5,
        resume=False,
    ):
        self.to_scan = servers
        self.servers_scanned = {}
        self.scan_order = []
        self.output = output
        self.noout = noout
        self.plot = plot
        self.timeout = timeout
        self.jobs = jobs
        self.resume = resume

    def init(self):
        if not self.resume:
            return
        try:
            with open(self.output) as f:
                log.warning("Using cached data from %s", self.output)
                for line_number, raw_line in enumerate(f, 1):
                    line = raw_line.strip().split(";")
                    if line == [""]:
                        continue
                    if len(line) != 5:
                        raise ValueError(
                            f"invalid cached CSV record on line {line_number}"
                        )
                    s, v = line[0], [NbuComponentType(line[1]), *line[2:]]
                    self.servers_scanned[s] = v
                    self.scan_order.append(s)
        except FileNotFoundError:
            pass

    def run(self):
        self.init()
        queued = set()
        pending = {}
        with ThreadPoolExecutor(max_workers=self.jobs) as executor:

            def submit(server):
                if (
                    server
                    and server not in queued
                    and server not in self.servers_scanned
                ):
                    queued.add(server)
                    self.scan_order.append(server)
                    pending[executor.submit(self.scan, server)] = server

            for server in self.to_scan:
                submit(server)

            while pending:
                done, _ = wait(pending, return_when=FIRST_COMPLETED)
                for future in done:
                    server = pending.pop(future)
                    self.servers_scanned[server] = future.result()
                    master = self.servers_scanned[server][2]
                    if master not in {"Unknown", "-"}:
                        if master not in queued and master not in self.servers_scanned:
                            log.info("Discovered new server to scan: %r", master)
                        submit(master)
        self.write_results()

    def write_results(self):
        if not self.noout:
            self.print()
        if self.plot:
            self.plotter()
        self.store()

    def need_scan(self, server):
        return bool(server and server not in self.servers_scanned)

    def scan(self, server):
        # Set here, not where the work is submitted: this runs in a worker
        # thread, and a fresh thread starts with an empty context rather
        # than a copy of the submitter's
        logfmt.set_target(server)
        log.info("Starting scan")
        nb = NetbackupServer(server, timeout=self.timeout)
        return nb.get_info()

    def result(self):
        order = self.scan_order or list(self.servers_scanned)
        return [
            self.get_server_result(server)
            for server in order
            if server in self.servers_scanned
        ]

    def store(self):
        with open(self.output, "w") as f:
            f.write("\n".join(self.result()))

    def print(self):
        tab = [["Machines", "Type", "Version", "Master", "Vnetd State"]]
        for r in self.result():
            tab.append(r.split(";"))
        print(tabulate(tab, headers="firstrow", tablefmt="grid"))

    @property
    def png_path(self):
        return Path(self.plot if self.plot.endswith(".png") else self.plot + ".png")

    def plotter(self):
        dotgraph = generate_dotgraph(self.result())
        image = dotgraph.pipe(format="png")
        self.png_path.parent.mkdir(parents=True, exist_ok=True)
        self.png_path.write_bytes(image)
        return 0

    def get_server_result(self, server):
        values = self.servers_scanned[server]
        return f"{server};{values[0].value};{values[1]};{values[2]};{values[3]}"


def parse_args():
    parser = argparse.ArgumentParser(description="NetBackup infrastructure scanner")
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument("targets", nargs="*", help="Target hosts")
    offline = parser.add_mutually_exclusive_group()
    offline.add_argument(
        "--from-json", metavar="FILE", help="Map saved nbuscan JSON offline"
    )
    offline.add_argument(
        "--from-gnmap", metavar="FILE", help="Map open TCP 1556 entries from nmap -oG"
    )
    parser.add_argument(
        "-i",
        "--input",
        help="Input file containing the list of hosts to scan",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        help="Run in verbose mode",
        action="count",
        default=0,
    )
    parser.add_argument(
        "-q",
        "--quiet",
        help="Disable output on stdout",
        action="store_true",
        default=False,
    )
    parser.add_argument(
        "-t", "--timeout", type=float, default=10, help="Network timeout in seconds"
    )
    parser.add_argument(
        "-j", "--jobs", type=int, default=5, help="Maximum concurrent host scans"
    )
    parser.add_argument(
        "--resume", action="store_true", help="Reuse hosts from an existing output CSV"
    )
    parser.add_argument(
        "-o",
        "--output",
        default="netbackup_infra.csv",
        help="CSV File output",
    )
    parser.add_argument(
        "--plot",
        default="netbackup_infra_map.png",
        help="Infrastructure map file output path",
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
    return parser, parser.parse_args()


def main():
    parser, args = parse_args()

    # Start by setting up logging. This tool logs through named loggers, which
    # unlike the module-level logging.info() do not bootstrap the root logger,
    # so without this its records would reach logging.lastResort: everything
    # below WARNING dropped and the rest stripped of its level.
    output.configure(output.ColorMode(args.color))
    logfmt.setup_logging()
    if args.verbose >= 2:
        logging.getLogger().setLevel(logging.DEBUG)
    elif args.verbose == 1:
        logging.getLogger().setLevel(logging.INFO)
    elif args.quiet:
        logging.getLogger().setLevel(logging.ERROR)
    else:
        logging.getLogger().setLevel(logging.WARNING)

    if args.jobs < 1:
        parser.error("--jobs must be at least 1")

    if (args.from_json or args.from_gnmap) and (args.targets or args.input):
        parser.error("offline imports cannot be combined with live targets or --input")

    report_path = args.from_json or args.from_gnmap
    if report_path:
        nb = NetbackupInfra(
            [], args.output, args.quiet, args.plot, args.timeout, args.jobs, args.resume
        )
        paths = [Path(report_path), Path(args.output)]
        if args.plot:
            paths.append(nb.png_path)
        try:
            for first, second in combinations(paths, 2):
                if first.resolve() == second.resolve() or (
                    first.exists() and second.exists() and first.samefile(second)
                ):
                    parser.error(f"input and output paths must be distinct: {second}")
        except OSError as exc:
            parser.error(str(exc))

    if args.from_gnmap:
        try:
            with open(args.from_gnmap, encoding="utf-8") as source:
                for line in source:
                    fields = line.rstrip().split("\t")
                    if not fields[0].startswith("Host: "):
                        continue
                    host = fields[0].split()[1]
                    for field in fields[1:]:
                        if field.startswith("Ports: ") and any(
                            port.strip().split("/")[:3] == ["1556", "open", "tcp"]
                            for port in field.removeprefix("Ports: ").split(",")
                        ):
                            nb.servers_scanned[host] = [
                                NbuComponentType.UNKNOWN,
                                "Unknown",
                                "Unknown",
                                "Unknown",
                            ]
                            break
        except (OSError, ValueError) as exc:
            parser.error(f"cannot import {args.from_gnmap}: {exc}")
        nb.write_results()
        return 0

    if args.from_json:
        try:
            with open(args.from_json, encoding="utf-8") as source:
                report = json.load(source)
            if not isinstance(report, dict):
                raise ValueError("expected an object keyed by host")
            for host, record in report.items():
                if not isinstance(record, dict):
                    raise ValueError(f"invalid record for {host!r}")
                pbx = record.get("pbx", {})
                vnetd = record.get("vnetd", {})
                if not isinstance(pbx, dict) or not isinstance(vnetd, dict):
                    raise ValueError(f"invalid pbx or vnetd record for {host!r}")
                role = NbuComponentType(pbx.get("guessed_role") or "Unknown")
                version = vnetd.get("version") or "Unknown"
                primary = vnetd.get("primary-server") or "Unknown"
                nb.servers_scanned[host] = [role, version, primary, "Unknown"]
        except (OSError, ValueError) as exc:
            parser.error(f"cannot import {args.from_json}: {exc}")
        nb.write_results()
        return 0

    # Get targets
    targets = []
    if args.input:
        with open(args.input) as f:
            targets = f.readlines()

        # Cleanup lines
        targets = [target for line in targets if (target := line.strip())]

    targets += args.targets
    if not targets:
        parser.print_help()
        exit(1)

    nb = NetbackupInfra(
        targets,
        output=args.output,
        noout=args.quiet,
        plot=args.plot,
        timeout=args.timeout,
        jobs=args.jobs,
        resume=args.resume,
    )
    try:
        nb.run()
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    return 0


if __name__ == "__main__":
    main()
