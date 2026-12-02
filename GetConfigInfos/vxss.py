from utils.network import open_vnetd_socket

from . import output
from .generic import ScanBaseClass


class TestVxssConfig(ScanBaseClass):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.vxss_info = None

    def name(self):
        """
        Full name of this scan
        """
        return "VXSS"

    def gloss(self):
        return "security configuration"

    USE_VXSS_MAP = {
        0: "AUTOMATIC",
        1: "REQUIRED",
        2: "PROHIBITED",
    }

    AUTHENTICATION_MAP = {
        0: "OFF",
        1: "ON",
    }

    AUTHORIZATION_MECHANISM_MAP = {
        0: "NIS",
        1: "NIS+",
        2: "PASSWD",
        3: "VXPD",
        4: "WINDOWS",
    }

    def _prettify(self, d, k, m):
        v = d.get(k, None)
        try:
            d[k] = m[int(v)]
        except (ValueError, KeyError):
            return v
        except TypeError:
            return "Unknown"

    async def _run(self):
        """
        Attempt to connect to vnetd and fetch information about VxSS
        """
        # Reset gathered info
        self.vxss_info = None

        sock = await open_vnetd_socket(self.host, timeout=self.timeout)
        try:
            self.vxss_info = await sock.get_security_info()

            if self.vxss_info:
                self._prettify(self.vxss_info, "USE_VXSS", self.USE_VXSS_MAP)
                self._prettify(
                    self.vxss_info, "USE_AUTHENTICATION", self.AUTHENTICATION_MAP
                )

                for domain in self.vxss_info["AUTHENTICATION_DOMAIN"]:
                    self._prettify(
                        domain, "mechanism", self.AUTHORIZATION_MECHANISM_MAP
                    )

                for network in self.vxss_info["VXSS_NETWORK"]:
                    self._prettify(network, "use_vxss", self.USE_VXSS_MAP)
            else:
                # Expected on hosts not answering this request: the section
                # then reads "No information"
                self.log.info("Failed to get security info from vnetd")
        finally:
            await sock.close()

    # Settings worth pointing out when they weaken the target's security
    WEAK_SETTINGS = {"USE_VXSS": "PROHIBITED", "USE_AUTHENTICATION": "OFF"}

    def _setting(self, key) -> str:
        raw = str(self.vxss_info[key])
        styles = ("red",) if self.WEAK_SETTINGS.get(key) == raw else ("green",)
        return output.style(raw, *styles)

    def _domains(self) -> tuple[str, str]:
        """
        Summary of the authentication domains and the table detailing them

        The broker is stated once when every domain shares it, since repeating
        it on each line is what made these lines unreadably long.
        """
        domains = self.vxss_info["AUTHENTICATION_DOMAIN"]
        brokers = {(domain["broker"], domain["port"]) for domain in domains}

        if len(brokers) == 1:
            broker, port = brokers.pop()
            summary = f"broker {output.style(f'{broker}:{port}', 'bold')}"
            rows = [(domain["domain"], domain["mechanism"]) for domain in domains]
        else:
            summary = f"{len(brokers)} brokers"
            rows = [
                (
                    domain["domain"],
                    domain["mechanism"],
                    f"{domain['broker']}:{domain['port']}",
                )
                for domain in domains
            ]
        return summary, output.table(rows)

    def _text(self) -> str:
        """
        Get a textual representation of the results
        """
        if not self.vxss_info:
            return output.NO_INFO

        rows = [
            ("USE_VXSS", self._setting("USE_VXSS")),
            ("USE_AUTHENTICATION", self._setting("USE_AUTHENTICATION")),
        ]
        for network in self.vxss_info["VXSS_NETWORK"]:
            rows.append(("VXSS_NETWORK", f"{network['network']} {network['use_vxss']}"))

        domains = self.vxss_info["AUTHENTICATION_DOMAIN"]
        if self.verbose:
            # Reproduce the format of bp.conf
            for domain in domains:
                rows.append(
                    (
                        "AUTHENTICATION_DOMAIN",
                        '{} "{}" {} {} {}'.format(
                            domain["domain"],
                            domain["comment"],
                            domain["mechanism"],
                            domain["broker"],
                            domain["port"],
                        ),
                    )
                )
            return output.fields(rows)

        if not domains:
            return output.fields(rows)

        summary, detail = self._domains()
        rows.append((f"domains ({len(domains)})", summary))
        return output.fields(rows) + "\n" + detail

    def _json(self) -> dict:
        """
        Get a dictionary representation of the results
        """
        return {"vxss": self.vxss_info}
