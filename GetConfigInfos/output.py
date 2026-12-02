"""
Terminal styling helpers

Colour is opt-out and must never leak into a redirected stream: styling stays
disabled until main() calls configure(), so library users and tests get plain
text by default.
"""

import enum
import os
import re
import sys

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

RESET = "\033[0m"
CODES = {
    "bold": "1",
    "dim": "2",
    "red": "31",
    "green": "32",
    "yellow": "33",
    "blue": "34",
    "magenta": "35",
    "cyan": "36",
}

# Role name (NbuComponentType value) -> styles
ROLE_STYLES = {
    "OpsCenter": ("magenta",),
    "Primary Server": ("green", "bold"),
    "Media Server": ("blue",),
    "Client": ("cyan",),
    "Unknown": ("dim",),
}

NO_INFO = "no information"
SKIPPED = "skipped"

# Values carrying no information, dimmed wherever they appear
EMPTY_VALUES = {"Unknown", NO_INFO, SKIPPED, "-"}

# Width results are laid out for
WIDTH = 78


class ColorMode(enum.Enum):
    AUTO = "auto"
    ALWAYS = "always"
    NEVER = "never"


class Channel(enum.Enum):
    """
    The two streams the tool writes to, judged for colour separately

    Results go to stdout and diagnostics to stderr, so one can be a terminal
    while the other is redirected to a file. A single flag would either strip
    the colour from a terminal or write escape sequences into a file.
    """

    RESULT = "result"
    DIAG = "diag"


_enabled = {Channel.RESULT: False, Channel.DIAG: False}


def _auto(stream) -> bool:
    """
    Whether a stream should be coloured when nothing was asked explicitly
    """
    isatty = getattr(stream, "isatty", None)
    return bool(isatty and isatty()) and not os.environ.get("NO_COLOR")


def configure(mode: ColorMode, result_stream=None, diag_stream=None) -> bool:
    """
    Enable or disable styling per channel, returning the result channel's flag

    In AUTO mode, colour is used only on a terminal and only when the NO_COLOR
    convention (https://no-color.org) does not ask otherwise; each stream is
    judged on its own. ALWAYS and NEVER are explicit, so they govern both
    channels and override NO_COLOR.

    A stream left as None is the one the channel normally writes to.
    """
    if mode == ColorMode.ALWAYS:
        _enabled[Channel.RESULT] = _enabled[Channel.DIAG] = True
    elif mode == ColorMode.NEVER:
        _enabled[Channel.RESULT] = _enabled[Channel.DIAG] = False
    else:
        _enabled[Channel.RESULT] = _auto(
            sys.stdout if result_stream is None else result_stream
        )
        _enabled[Channel.DIAG] = _auto(
            sys.stderr if diag_stream is None else diag_stream
        )
    return _enabled[Channel.RESULT]


def enabled(channel: Channel = Channel.RESULT) -> bool:
    """
    Whether styling is currently enabled for a channel
    """
    return _enabled[channel]


def _style(channel: Channel, text: str, names: tuple) -> str:
    if not _enabled[channel] or not names or not text:
        return text
    codes = ";".join(CODES[name] for name in names)
    return f"\033[{codes}m{text}{RESET}"


def style(text: str, *names: str) -> str:
    """
    Wrap text in the given styles, or return it untouched when disabled
    """
    return _style(Channel.RESULT, text, names)


def diag_style(text: str, *names: str) -> str:
    """
    Style text for the diagnostic stream, which has its own colour decision
    """
    return _style(Channel.DIAG, text, names)


def strip(text: str) -> str:
    """
    Remove every escape sequence, to measure or compare rendered text
    """
    return ANSI_RE.sub("", text)


def role(name: str, text: str | None = None) -> str:
    """
    Style a component role, optionally rendering a different text (e.g. padded)
    """
    return style(name if text is None else text, *ROLE_STYLES.get(name, ("dim",)))


def value(raw: str, text: str | None = None, names: tuple = ()) -> str:
    """
    Style a scan value, dimming the ones that carry no information
    """
    if raw in EMPTY_VALUES:
        names = ("dim",)
    return style(raw if text is None else text, *names)


def width(text: str) -> int:
    """
    Rendered width of a string, ignoring any escape sequence
    """
    return len(strip(text))


def section(name: str, gloss: str = "") -> str:
    """
    Title of a result section: the service name, then what it reports on
    """
    title = style(name, "cyan", "bold")
    return f"{title} {style('· ' + gloss, 'dim')}" if gloss else title


def heading(text: str) -> str:
    """
    A target title, underlined to the width of its own text
    """
    return f"{text}\n{style('─' * width(text), 'dim')}"


def fields(rows, indent: str = "  ", gap: int = 4) -> str:
    """
    Render (key, value) pairs with the values in an aligned column

    A value may hold several lines: the extra ones line up under the first,
    which is what lets a long list keep its own column.
    """
    rows = [(key, "" if val is None else str(val)) for key, val in rows]
    if not rows:
        return ""

    key_width = max(width(key) for key, _ in rows)
    lines = []
    for key, val in rows:
        prefix = f"{indent}{key}{' ' * (key_width - width(key) + gap)}"
        val_lines = val.split("\n")
        lines.append((prefix + val_lines[0]).rstrip())
        lines.extend(" " * width(prefix) + line for line in val_lines[1:])
    return "\n".join(lines)


def value_width(rows, indent: str = "  ", gap: int = 4) -> int:
    """
    Space left for the values of a fields() block, to wrap them beforehand
    """
    keys = [width(key) for key, _ in rows] or [0]
    return max(WIDTH - len(indent) - max(keys) - gap, 20)


def table(rows, indent: str = "    ", gap: int = 2) -> str:
    """
    Render rows of cells in aligned columns
    """
    rows = [tuple(str(cell) for cell in row) for row in rows]
    if not rows:
        return ""

    columns = max(len(row) for row in rows)
    widths = [
        max((width(row[i]) for row in rows if len(row) > i), default=0)
        for i in range(columns)
    ]
    lines = []
    for row in rows:
        cells = [
            cell if i == len(row) - 1 else cell + " " * (widths[i] - width(cell))
            for i, cell in enumerate(row)
        ]
        lines.append((indent + (" " * gap).join(cells)).rstrip())
    return "\n".join(lines)
