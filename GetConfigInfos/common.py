import enum


class ScanState(enum.Enum):
    PENDING = 0
    RUNNING = 1
    SUCCESS = 2
    SKIPPED = 3
    ERROR = -1


class NbuComponentType(enum.Enum):
    OPSCENTER = "OpsCenter"
    PRIMARY = "Primary Server"
    MEDIA = "Media Server"
    CLIENT = "Client"
    UNKNOWN = "Unknown"


def _decode_nbu_version(code):
    """Decode a NetBackup component version code (e.g. '1110000' -> '11.1').

    NetBackup packs its version as ``major*100000 + minor*10000 +
    maintenance*1000`` (so 6- or 7-digit codes: 8.2 -> 820000,
    8.1.2 -> 812000, 11.1 -> 1110000). Codes outside that range are not
    NetBackup version codes and are rejected (returns ``None``).
    """
    if not isinstance(code, str) or not code.isdigit():
        return None
    n = int(code)
    if not 100_000 <= n < 10_000_000:
        return None
    major = n // 100_000
    minor = (n // 10_000) % 10
    maintenance = (n // 1_000) % 10
    if maintenance:
        return f"{major}.{minor}.{maintenance}"
    return f"{major}.{minor}"


def _decode_opscenter_version(code):
    """Decode an OpsCenter version code (e.g. '10110000' -> '10.1.1').

    OpsCenter versions are scraped as a dotted string and packed by dropping
    the dots and appending ``'0000'`` (10.1.1 -> '10110000', 9.0 -> '900000').
    They commonly carry three segments, so this is decoded on its own path
    (not the NetBackup integer formula, which would misread the major number).
    """
    if not isinstance(code, str) or not code.isdigit() or not code.endswith("0000"):
        return None
    core = code[:-4]
    if not core:
        return None
    # A two-digit major for the 10+/11+ releases, a single digit otherwise;
    # every remaining digit is its own segment (minor, maintenance, ...).
    if core.startswith("1") and len(core) >= 3:
        major, rest = core[:2], core[2:]
    else:
        major, rest = core[:1], core[1:]
    return ".".join([major, *rest])


# The REST API spells a version "NetBackup_11.1.0.2" where vnetd reports a
# packed code. Only the number is the version, and every caller here renders
# it next to the word NetBackup already.
API_VERSION_PREFIX = "NetBackup_"


def _version_text(code) -> str:
    """The raw version as text, without the REST API's prefix."""
    return "" if code is None else str(code).removeprefix(API_VERSION_PREFIX)


def format_nbu_version(code, component_type=None):
    """Render a packed version code as ``'<version> ( <code> )'``.

    OpsCenter and NetBackup components pack versions differently, so the
    component type selects the decoder. Anything that is not a decodable
    code (``'Unknown'``, an already human-readable ``'10.5'``, ``None``) is
    returned unchanged so callers never show an empty ``( )``.
    """
    raw = _version_text(code) or "Unknown"
    if component_type == NbuComponentType.OPSCENTER:
        version = _decode_opscenter_version(raw)
    else:
        version = _decode_nbu_version(raw)
    return f"{version} ( {raw} )" if version else raw


def nbu_version_key(code, component_type=None):
    """Return the ``major.minor`` colouring key for a version, or ``None``.

    Maintenance releases share their minor's colour (11.1 and 11.1.1 both map
    to ``'11.1'``), and already human-readable values ('10.5') are accepted as
    is. Anything undecodable (``'Unknown'``, ``'-'``, ``None``) yields ``None``
    so the caller falls back to the default colour.
    """
    raw = _version_text(code)
    if "." in raw:
        version = raw
    elif component_type == NbuComponentType.OPSCENTER:
        version = _decode_opscenter_version(raw)
    else:
        version = _decode_nbu_version(raw)
    if not version:
        return None
    return ".".join(version.split(".")[:2])
