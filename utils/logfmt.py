"""
The shared log line for the three tools.

Scanning runs several targets at once, so the lines of different hosts
interleave. A line that does not say which target it belongs to, or where in
the tool it came from, is close to useless in that stream — and most messages
never said either. This renders both as columns, next to the level:

    WARNING 192.0.2.19      api     No answer within 10s
    INFO    198.51.100.122  vxss    Starting scan

The target travels in a context variable rather than in every call, which is
what lets the socket and TLS helpers name their target without having it
passed down to them. Set it in the per-target unit of work: a task created
by asyncio snapshots the context at creation, and a fresh worker thread
starts with an empty one, so setting it any earlier reaches neither.

Widths are fixed, because a streaming log cannot know what is coming. A value
that does not fit pushes the line wider instead of being truncated: a clipped
FQDN would defeat the point of naming the target at all.
"""

import contextvars
import logging
import sys

from GetConfigInfos import output

# Loggers whose tag is shortened to the last component of their name. Anything
# else keeps its full dotted name, so a third-party record cannot read as if
# it were one of ours.
PROJECT_PREFIXES = (
    "GetConfigInfos.",
    "utils.",
    "PreAuthCartography.",
    "ListUsersInfoFromDB.",
)

# "WARNING" and "network" fit exactly, an IPv4 address needs 15, and the tag
# column has to hold the longest tool name, "nbudbdump".
LEVEL_WIDTH = 7
TARGET_WIDTH = 15
TAG_WIDTH = 9

# Marks the handler this module installed, so a second call replaces its own
# handler instead of stacking another one on the root logger
_HANDLER_FLAG = "_nbu_handler"

current_target: contextvars.ContextVar[str] = contextvars.ContextVar(
    "current_target", default=""
)


def set_target(target: str) -> None:
    """
    Name the target whose work the caller's context is doing
    """
    current_target.set(target)


# Control characters are shown escaped rather than dropped: a host that sends
# them is worth noticing, and silently swallowing them hides that.
_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}
_CONTROL = {
    code: _ESCAPES.get(chr(code), f"\\x{code:02x}") for code in [*range(0x20), 0x7F]
} | {code: f"\\x{code:02x}" for code in range(0x80, 0xA0)}


def _printable(text: str) -> str:
    """
    Escape anything that would act on the terminal rather than show in it

    The target and the message both carry bytes the scanned host chose: the
    next target comes out of a host's own vnetd answer, names come out of its
    certificate, and some messages interpolate a raw response body. Matching
    the colour-code pattern is not enough -- it leaves ESC c (reset),
    ESC [ 2J (clear), OSC title-setting, carriage returns, and newlines that
    forge a whole extra log line, correctly aligned columns and all.
    """
    return text.translate(_CONTROL)


def _tag(name: str) -> str:
    """
    The origin column for a logger name
    """
    if name.startswith(PROJECT_PREFIXES):
        return name.rpartition(".")[2]
    return name


class ScanFormatter(logging.Formatter):
    """
    Renders a record as level, target and origin columns, then the message
    """

    def format(self, record: logging.LogRecord) -> str:
        # Both of these carry bytes chosen by the host being scanned, so they
        # are neutralised before anything else happens to them
        target = _printable(current_target.get())
        message = _printable(record.getMessage())
        cells = (
            record.levelname.ljust(LEVEL_WIDTH),
            target.ljust(TARGET_WIDTH),
            _tag(record.name).ljust(TAG_WIDTH),
        )

        # Padding is computed on the unstyled text, so escapes never shift a
        # column and stripping them restores the exact layout
        if record.levelno >= logging.WARNING:
            colour = "red" if record.levelno >= logging.ERROR else "yellow"
            prefix = " ".join(
                (
                    output.diag_style(cells[0], colour),
                    output.diag_style(cells[1], "bold"),
                    output.diag_style(cells[2], "cyan"),
                )
            )
            line = f"{prefix} {message}"
        else:
            # Below WARNING the whole line recedes, rather than picking out
            # parts of a message that was not worth the reader's attention
            line = output.diag_style(f"{' '.join(cells)} {message}", "dim")

        if record.exc_info:
            line += "\n" + self.formatException(record.exc_info)
        if record.stack_info:
            line += "\n" + self.formatStack(record.stack_info)
        return line


def setup_logging(stream=None) -> None:
    """
    Send the root logger through ScanFormatter, replacing any earlier handler

    This has to be called by every entry point. A named logger does not
    bootstrap the root logger the way the module-level logging.info() does,
    so without it the records reach logging.lastResort: everything below
    WARNING is dropped and what survives arrives without its level.
    """
    root = logging.getLogger()
    for handler in [h for h in root.handlers if getattr(h, _HANDLER_FLAG, False)]:
        root.removeHandler(handler)

    handler = logging.StreamHandler(sys.stderr if stream is None else stream)
    handler.setFormatter(ScanFormatter())
    setattr(handler, _HANDLER_FLAG, True)
    root.addHandler(handler)
