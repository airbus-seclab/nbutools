#!/usr/bin/env python3
import argparse
import asyncio
import enum
import json
import logging
import textwrap
from dataclasses import dataclass

from utils import logfmt
from utils.version import __version__

from . import output
from .api import GetApiInfo
from .common import format_nbu_version
from .pbx import ListPbxExtensions
from .secure_vnetd import GetSecureVnetdInfo
from .vnetd import GetVnetdInfo
from .vxss import TestVxssConfig

log = logging.getLogger("nbuscan")

NBU_SCANNERS = [
    GetVnetdInfo,
    GetSecureVnetdInfo,
    TestVxssConfig,
    ListPbxExtensions,
    GetApiInfo,
]


class OutputFormat(enum.Enum):
    PLAIN = "plain"
    JSON = "json"


@dataclass
class ScanResult:
    target: str
    data: dict
    text: str


SUMMARY_HEADERS = ("TARGET", "ROLE", "VERSION", "PRIMARY SERVER", "PBX EXTS")


def summarize(target: str, data: dict) -> tuple:
    """
    Build the summary row of a target from its JSON scan results
    """
    vnetd = data.get("vnetd") or {}
    pbx = data.get("pbx") or {}
    extensions = pbx.get("extensions") or {}

    # A server that enforces secure communications closes the cleartext vnetd
    # channel as soon as a request reaches it, so vnetd reports nothing on
    # exactly the hosts most worth identifying. The REST API carries the same
    # two facts on /security/serverinfo, so fall back to it rather than
    # claiming not to know. format_nbu_version passes its already readable
    # string through untouched, while vnetd's packed code renders in full,
    # which is why vnetd keeps precedence when it does answer.
    serverinfo = ((data.get("api") or {}).get("security") or {}).get("serverinfo") or {}

    # A failed vnetd scan reports the string "Unknown", which is truthy, so
    # each fallback has to test the value rather than lean on `or`
    missing = (None, "", "Unknown")

    version = vnetd.get("version")
    if version in missing:
        version = serverinfo.get("nbuVersion")

    primary = vnetd.get("primary-server")
    if primary in missing:
        # Only a primary server is scanned through the API, so the name it
        # reports for itself is also that target's primary server
        primary = serverinfo.get("serverName") or "Unknown"

    return (
        target,
        pbx.get("guessed_role", "Unknown"),
        format_nbu_version(version),
        primary,
        f"{sum(1 for found in extensions.values() if found)}/{len(extensions)}",
    )


def format_target_header(target: str, data: dict) -> str:
    """
    Title of a target's block, stating what the target is at a glance
    """
    _, role, version, _, _ = summarize(target, data)
    separator = output.style("·", "dim")
    return output.heading(
        f"{output.style(target, 'bold')} {separator} {output.role(role)} "
        f"{separator} NetBackup {output.value(version, names=('green',))}"
    )


def _summary_styles(column: int, text: str) -> tuple:
    """
    Styles of a summary cell, by column and content
    """
    if text in output.EMPTY_VALUES:
        return ("dim",)
    if column == 1:
        return output.ROLE_STYLES.get(text, ("dim",))
    if column == 2:
        return ("green",)
    return ()


def format_summary(rows: list[tuple]) -> str:
    """
    Render summary rows as an aligned table, one line per target

    Padding is computed on the unstyled text and applied before styling, so
    escape sequences never break the column alignment.
    """
    table = [SUMMARY_HEADERS, *rows]
    widths = [max(len(str(row[i])) for row in table) for i in range(len(table[0]))]
    lines = []
    for index, row in enumerate(table):
        cells = []
        for column, (cell, width) in enumerate(zip(row, widths, strict=True)):
            text = str(cell)
            # The last column needs no padding, which keeps lines rstrip()ed
            padded = text if column == len(widths) - 1 else text.ljust(width)
            if index == 0:
                cells.append(output.style(padded, "bold"))
            else:
                cells.append(output.style(padded, *_summary_styles(column, text)))
        lines.append("  ".join(cells))
    return "\n".join(lines)


async def scan(
    target: str, nb_threads: int, timeout: int, verbose: int, out_format: OutputFormat
):
    # Name the target for every log line this scan produces, including the
    # ones the socket helpers emit. It has to be set here rather than in
    # scan_targets: asyncio snapshots the context when a task is created, so
    # setting it before the tasks exist would give them all the same value.
    logfmt.set_target(target)

    out = {}
    scanners = [
        cls(host=target, nb_threads=nb_threads, timeout=timeout, verbose=verbose)
        for cls in NBU_SCANNERS
    ]

    async with asyncio.TaskGroup() as tg:
        for scanner in scanners:
            scanner.scanners = scanners
            tg.create_task(scanner.run())

    # The structured results are always collected: the JSON output prints them
    # and the plaintext output builds its summary table from them
    for scanner in scanners:
        out |= scanner.json()

    text = ""
    if out_format == OutputFormat.PLAIN:
        sections = []
        for scanner in scanners:
            body = scanner.text() or output.NO_INFO
            if body in output.EMPTY_VALUES:
                body = textwrap.indent(output.value(body), "  ")
            sections.append(
                output.section(scanner.name(), scanner.gloss()) + "\n" + body
            )
        text = "\n\n".join(sections)
    return ScanResult(target, out, text)


async def scan_targets(
    targets: list[str],
    jobs: int,
    timeout: float,
    verbose: int,
    out_format: OutputFormat,
):
    semaphore = asyncio.Semaphore(jobs)

    async def bounded_scan(target):
        async with semaphore:
            return await scan(target, jobs, timeout, verbose, out_format)

    tasks = [asyncio.create_task(bounded_scan(target)) for target in targets]
    out = {}
    first_plain_result = True
    for task in asyncio.as_completed(tasks):
        result = await task
        out[result.target] = result.data
        if out_format == OutputFormat.PLAIN:
            if not first_plain_result:
                print("\n")
            first_plain_result = False
            print(format_target_header(result.target, result.data))
            print()
            # Flushed once the block is whole, so a scan that is piped, paged
            # or redirected hands over each target as it finishes. Python
            # buffers by block off a terminal, which otherwise holds the
            # entire run back until the process exits.
            print(result.text, flush=True)

    # Wrap up with an overview, in input order, when there is more than one target
    if out_format == OutputFormat.PLAIN and len(out) > 1:
        rows = [summarize(target, out[target]) for target in dict.fromkeys(targets)]
        print("\n\n" + output.style("[nbuscan summary]", "bold"))
        print(format_summary(rows))
    return out


def resolve_log_level(verbose: int, quiet: bool, log_level: str | None) -> int:
    """
    The logging level the flags ask for, most binding flag first

    -q wins over everything, as it did before this ladder existed, so
    `-q -l INFO` keeps its old meaning. An explicit -l then wins over the -v
    count, which is why -l has no default: that is how "not given" is told
    apart from "given as WARNING".

    A single -v deliberately does not raise logging. It asks for complete
    results, and the whole point is to get them without the INFO lines.
    """
    if quiet:
        return logging.ERROR
    if log_level is not None:
        return getattr(logging, log_level)
    if verbose >= 3:
        return logging.DEBUG
    if verbose == 2:
        return logging.INFO
    return logging.WARNING


def build_parser() -> argparse.ArgumentParser:
    """
    The command line, built apart from main() so the flags can be tested
    """
    parser = argparse.ArgumentParser(description="NetBackup scanner tool")
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )

    parser.add_argument("targets", nargs="*", help="Target hosts")
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=5,
        help="Maximum concurrent target scans and probes per target",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        help="Show complete results; repeat to add logging (-vv info, -vvv debug)",
        action="count",
        default=0,
    )
    parser.add_argument(
        "-q",
        "--quiet",
        help="Run in quiet mode",
        action="store_true",
        default=False,
    )
    parser.add_argument(
        "-l",
        "--log-level",
        help="Set the log level outright, overriding -v (default: WARNING)",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        default=None,
    )
    parser.add_argument(
        "-t", "--timeout", type=float, default=10, help="Timeout for TCP connections"
    )
    parser.add_argument(
        "-f",
        "--format",
        help="Output format",
        choices=[e.value for e in OutputFormat],
        default="plain",
    )
    parser.add_argument(
        "-i",
        "--input",
        help="Input file containing the list of hosts to scan",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Output file",
    )
    parser.add_argument(
        "--color",
        help="Colorize the plaintext output (default: only on a terminal)",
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
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    output.configure(output.ColorMode(args.color))

    # Start by setting up logging: diagnostics go to stderr, results to stdout
    logfmt.setup_logging()
    logging.getLogger().setLevel(
        resolve_log_level(args.verbose, args.quiet, args.log_level)
    )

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

    if args.jobs < 1:
        parser.error("--jobs must be at least 1")

    # Check whether the number of jobs is reasonable
    if args.jobs > 20:
        log.warning(
            "Running with a high number of concurrent jobs may yield incorrect "
            "results! pbx_exchange is not designed to handle high numbers of "
            "clients and could return false positives/negatives"
        )

    # Check where and how to write the output
    out_format = OutputFormat(args.format)
    if args.output and out_format == OutputFormat.PLAIN:
        log.error("--output option is not supported with plaintext format")
        exit(1)

    # Scan all targets on one event loop, with bounded target concurrency.
    out_dict = asyncio.run(
        scan_targets(targets, args.jobs, args.timeout, args.verbose, out_format)
    )

    # Write the output if it wasn't already done during the scan
    if out_format == OutputFormat.JSON:
        if args.output:
            with open(args.output, "w") as f:
                json.dump(out_dict, f)
        else:
            print(json.dumps(out_dict, indent=2))


if __name__ == "__main__":
    main()
