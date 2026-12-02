from utils.network import get_vnetd_secure_metadata

from . import output
from .generic import ScanBaseClass


class GetSecureVnetdInfo(ScanBaseClass):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.metadata = {}

    def name(self):
        return "VNETD_SECURE"

    def gloss(self):
        return "pre-auth proxy metadata"

    async def _run(self):
        self.metadata = await get_vnetd_secure_metadata(self.host, timeout=self.timeout)

    def _domains(self):
        proxy = self.metadata.get("remote_proxy_info") or {}
        domains = []
        for issuer in proxy.get("issuers_included") or []:
            domain = issuer.get("domain_id")
            usage = issuer.get("ca_usage")
            if domain:
                domains.append(f"{domain} ({usage})" if usage else domain)
        return ", ".join(domains) or "Unknown"

    def _text(self):
        proxy = self.metadata.get("remote_proxy_info") or {}
        endpoint = self.metadata.get("remote_endpoint_info") or {}
        if not proxy and not endpoint:
            return output.NO_INFO

        rows = [
            ("hostname", output.value(endpoint.get("local_hostname") or "Unknown")),
            ("client name", output.value(endpoint.get("local_client") or "Unknown")),
            ("NBCA domain", output.value(self._domains())),
            ("secure peer", str(endpoint.get("secure_peer", "Unknown"))),
        ]
        if self.verbose:
            rows.extend(
                [
                    ("service", endpoint.get("service") or "Unknown"),
                    ("process", endpoint.get("exe_name") or "Unknown"),
                    ("local identity", self._identity(endpoint)),
                    ("daemon PID", endpoint.get("pid", "Unknown")),
                    ("proxy PID", proxy.get("pid", "Unknown")),
                    ("proxy version", proxy.get("proxy_version", "Unknown")),
                ]
            )
        return output.fields(rows)

    @staticmethod
    def _identity(endpoint):
        user = endpoint.get("local_user")
        group = endpoint.get("local_group")
        if user and group:
            return f"{user}:{group}"
        return user or group or "Unknown"

    def _json(self):
        return {"vnetd-secure": self.metadata}
