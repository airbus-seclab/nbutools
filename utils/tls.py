"""
Reading the names a TLS server presents for itself.

NetBackup's REST gateway answers 400 when the request does not name the host
its certificate was issued for, so probing by IP alone gets nowhere. The
certificate itself states which names it will answer to, and it hands that
over before any authentication — so one unverified handshake tells us how to
address the host.

The names are pulled straight out of the DER, so the tool keeps working with
nothing but the standard library. Only the subject alternative names are
read: that is what hostname checks are based on, and a certificate without
them simply yields nothing here, leaving the caller to its other sources.
"""

import asyncio
import contextlib
import logging
import ssl

log = logging.getLogger(__name__)

# OIDs in the DER form we search the certificate for
_OID_SAN = bytes.fromhex("0603551d11")  # 2.5.29.17 subjectAltName

_TAG_OCTET_STRING = 0x04
_TAG_SEQUENCE = 0x30
_TAG_DNS_NAME = 0x82  # GeneralName [2] dNSName


def _read_length(der: bytes, pos: int) -> tuple[int, int]:
    """
    Read a DER length, returning it with the position of the value
    """
    if pos >= len(der):
        raise ValueError("truncated DER length")
    first = der[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    count = first & 0x7F
    if count == 0 or pos + count > len(der):
        raise ValueError("unsupported or truncated DER length")
    return int.from_bytes(der[pos : pos + count], "big"), pos + count


def _read_element(der: bytes, pos: int) -> tuple[int, bytes, int]:
    """
    Read one DER element, returning its tag, value and the next position
    """
    if pos >= len(der):
        raise ValueError("truncated DER element")
    tag = der[pos]
    length, pos = _read_length(der, pos + 1)
    end = pos + length
    if end > len(der):
        raise ValueError("DER element runs past the end")
    return tag, der[pos:end], end


def _dns_names(general_names: bytes) -> list[str]:
    """
    Collect the dNSName entries of a DER-encoded GeneralNames sequence
    """
    try:
        tag, names, _ = _read_element(general_names, 0)
    except ValueError:
        return []
    if tag != _TAG_SEQUENCE:
        return []

    found, pos = [], 0
    while pos < len(names):
        try:
            tag, value, pos = _read_element(names, pos)
        except ValueError:
            break
        if tag == _TAG_DNS_NAME:
            with contextlib.suppress(UnicodeDecodeError):
                found.append(value.decode("ascii"))
    return found


def certificate_names(der: bytes) -> list[str]:
    """
    Names a DER-encoded certificate claims, in the order it lists them
    """
    start = der.find(_OID_SAN)
    if start < 0:
        return []

    # The value follows the OID, with an optional "critical" boolean between
    pos = start + len(_OID_SAN)
    for _ in range(2):
        try:
            tag, value, after = _read_element(der, pos)
        except ValueError:
            return []
        if tag == _TAG_OCTET_STRING:
            return _dns_names(value)
        pos = after
    return []


async def peer_certificate(host: str, port: int, timeout: float = 5) -> bytes | None:
    """
    Handshake with a host and return the certificate it presents, unverified

    Verification is deliberately off: these are internal certificates issued
    by NetBackup's own CA, and we are reading what the host says about
    itself, not trusting it.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    writer = None
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(host, port, ssl=context)
        sock = writer.get_extra_info("ssl_object")
        return sock.getpeercert(binary_form=True) if sock else None
    except (OSError, ssl.SSLError) as e:
        log.debug("No certificate from port %d: %s", port, e)
        return None
    finally:
        if writer is not None:
            writer.close()
            with contextlib.suppress(OSError, ssl.SSLError):
                await writer.wait_closed()


async def server_names(host: str, port: int, timeout: float = 5) -> list[str]:
    """
    Names the TLS service at host:port answers to, empty if it states none
    """
    der = await peer_certificate(host, port, timeout)
    if not der:
        return []
    names = certificate_names(der)
    log.debug("Port %d presents a certificate for %s", port, names)
    return names
