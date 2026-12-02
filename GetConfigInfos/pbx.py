import asyncio
import textwrap

from utils.network import PBXSocket

from . import output
from .common import NbuComponentType, ScanState
from .generic import ScanBaseClass


class ListPbxExtensions(ScanBaseClass):
    OPS_PBX_EXTENSIONS = {
        "CycloneDomainService",
        "InSecCycloneDomainService",
        "opscenter_agent_pd",
        "OPSCENTER_PBXSSLServiceID",
        "SclInsecure",
        "SclInsecure6x",
        "SclSecure6x",
        "SclSecureI",
        "SclSecureIc",
        "SearchBroker",
        "SearchService",
    }
    PRIMARY_PBX_EXTENSIONS = {
        "HTTPTUNNEL",
        "TLSPROXY",
        "bpcd",
        "bpdbm",
        "bpdbm-auth-only",
        "bpjobd",
        "bprd",
        "DiscoveryService",
        "DiscoveryService_secsvc",
        "EMM",
        "nbars",
        "nbatd",
        "nbaudit",
        "nbazd",
        "NBDSMFSM",
        "nbevtmgr",
        "NBFSMCLIENT",
        "nbim",
        "nbjm",
        "nbpem",
        "nbrb",
        "NBREM",
        "nbrmms",
        "nbrmms_secsvc",
        "nbsl",
        "nbsl_secsvc",
        "nbstserv",
        "nbsvcmon",
        "nbsvcmon_secsvc",
        "nbvault",
        "vmd",
        "vnetd",
        "vnetd-auth-only",
        "vnetd-no-auth",
        "vnetd-ssa",
    }
    MEDIA_PBX_EXTENSIONS = {
        "HTTPTUNNEL",
        "TLSPROXY",
        "bpcd",
        "DiscoveryService",
        "DiscoveryService_secsvc",
        "nbrmms",
        "nbrmms_secsvc",
        "nbsl",
        "nbsl_secsvc",
        "nbsvcmon",
        "nbsvcmon_secsvc",
        "vmd",
        "vnetd",
        "vnetd-auth-only",
        "vnetd-no-auth",
        "vnetd-ssa",
    }
    CLIENT_PBX_EXTENSIONS = {
        "bpcd",
        "DiscoveryService",
        "DiscoveryService_secsvc",
        "vnetd",
        "vnetd-auth-only",
        "vnetd-no-auth",
        "vnetd-ssa",
    }
    PBX_EXTENSIONS = sorted(
        OPS_PBX_EXTENSIONS
        | PRIMARY_PBX_EXTENSIONS
        | MEDIA_PBX_EXTENSIONS
        | CLIENT_PBX_EXTENSIONS,
        key=str.casefold,
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.extension_states = {}

    def name(self):
        """
        Full name of this scan
        """
        return "PBX_EXCHANGE"

    def gloss(self):
        return "registered services"

    async def _scan_ext(self, ext: str) -> bool:
        """
        Internal method returning whether an extension was found or not
        """
        async with self._semaphore:
            sock = PBXSocket(self.host, timeout=self.timeout)
            try:
                await sock.connect()
                await sock.handshake(ext)
                self.log.info("Found accessible extension %s", ext)
                return True
            except (ConnectionError, OSError, RuntimeError, TimeoutError):
                return False
            finally:
                await sock.close()

    def _guess_role(self) -> NbuComponentType:
        # Build a set of available extensions to compare with those specific to
        # each component
        extensions = {
            ext for ext in self.extension_states if self.extension_states[ext]
        }

        # First, check if it's an OpsCenter since it has very unique extensions
        ops_unique_exts = self.OPS_PBX_EXTENSIONS - (
            self.PRIMARY_PBX_EXTENSIONS
            | self.MEDIA_PBX_EXTENSIONS
            | self.CLIENT_PBX_EXTENSIONS
        )
        if extensions & ops_unique_exts:
            return NbuComponentType.OPSCENTER

        # Move on to the primary server as it has plenty of unique extensions
        primary_unique_exts = self.PRIMARY_PBX_EXTENSIONS - (
            self.MEDIA_PBX_EXTENSIONS | self.CLIENT_PBX_EXTENSIONS
        )
        if extensions & primary_unique_exts:
            return NbuComponentType.PRIMARY

        # Now, the media server
        media_unique_exts = self.MEDIA_PBX_EXTENSIONS - self.CLIENT_PBX_EXTENSIONS
        if extensions & media_unique_exts:
            return NbuComponentType.MEDIA

        # Finally, at least check some of the client extensions are present
        if extensions & self.CLIENT_PBX_EXTENSIONS:
            return NbuComponentType.CLIENT

        return NbuComponentType.UNKNOWN

    def guess_role(self) -> NbuComponentType:
        """
        Attempt to guess the role of the scanned host based on the discovered
        extensions
        """
        if self.state == ScanState.PENDING:
            raise RuntimeError("The run function has not been called")
        elif self.state == ScanState.RUNNING:
            raise RuntimeError("The scan is not done running")
        return self._guess_role()

    async def _run(self):
        """
        Iterate over all know extensions and check whether they are reachable
        through pbx_exchange or not
        """
        # Reset extension states
        self.extension_states = dict.fromkeys(self.PBX_EXTENSIONS, False)

        # Run one task for each extension
        tasks = [self._scan_ext(ext) for ext in self.PBX_EXTENSIONS]
        results = await asyncio.gather(*tasks)

        # Populate the dictionary of extensions states
        self.extension_states = {
            self.PBX_EXTENSIONS[i]: results[i] for i in range(len(self.PBX_EXTENSIONS))
        }

    def _text(self) -> str:
        """
        Get a textual representation of the results
        """
        role = self.guess_role().value
        found = [ext for ext in self.PBX_EXTENSIONS if self.extension_states[ext]]
        total = len(self.PBX_EXTENSIONS)
        count = output.style(
            f"{len(found)}/{total}", *(("green", "bold") if found else ("dim",))
        )

        rows = [("role", output.role(role)), ("extensions", f"{count} reachable")]

        if self.verbose:
            # One line per known extension, reachable or not
            states = [
                (
                    ext,
                    output.style(
                        "[OK]" if self.extension_states[ext] else "[ERROR]",
                        *(("green",) if self.extension_states[ext] else ("red",)),
                    ),
                )
                for ext in self.PBX_EXTENSIONS
            ]
            return output.fields(rows) + "\n" + output.table(states)

        if found:
            # Wrap the list so it keeps to the value column of the fields block
            listing = textwrap.fill(
                ", ".join(found),
                width=output.value_width(rows),
                break_on_hyphens=False,
            )
            rows[-1] = ("extensions", f"{count} reachable\n{listing}")
        return output.fields(rows)

    def _json(self) -> dict:
        """
        Get a dictionary representation of the results
        """
        return {
            "pbx": {
                "extensions": self.extension_states,
                "guessed_role": self.guess_role().value,
            }
        }
