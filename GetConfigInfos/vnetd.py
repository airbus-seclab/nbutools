from utils.network import open_vnetd_socket

from . import output
from .common import format_nbu_version
from .generic import ScanBaseClass


class GetVnetdInfo(ScanBaseClass):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.nbu_version = "Unknown"
        self.primary_server = "Unknown"

    def name(self):
        """
        Full name of this scan
        """
        return "VNETD"

    def gloss(self):
        return "identity & version"

    async def _run(self):
        """
        Attempt to connect to vnetd and fetch information
        """
        # Reset gathered info
        self.nbu_version = "Unknown"
        self.primary_server = "Unknown"

        sock = await open_vnetd_socket(self.host, timeout=self.timeout)
        try:
            self.nbu_version = await sock.get_version() or self.nbu_version
            self.primary_server = await sock.get_primary_server() or self.primary_server
        finally:
            await sock.close()

    def _text(self) -> str:
        """
        Get a textual representation of the results
        """
        version = format_nbu_version(self.nbu_version)
        return output.fields(
            [
                ("version", output.value(version, names=("green",))),
                (
                    "primary server",
                    output.value(self.primary_server, names=("bold",)),
                ),
            ]
        )

    def _json(self) -> dict:
        """
        Get a dictionary representation of the results
        """
        return {
            "vnetd": {
                "version": self.nbu_version,
                "primary-server": self.primary_server,
            }
        }
