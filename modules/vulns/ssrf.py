from core.requestor import Requestor
from core.utils import logger


class SSRFScanner:
    """
    Server-Side Request Forgery (SSRF) Scanner.
    Probes URL parameters that may cause the server to make outbound requests.
    """
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        self.vulnerabilities = []
        self.technologies = []

    def set_technologies(self, technologies):
        self.technologies = technologies

    def run(self):
        logger.info(f"[*] Testing for SSRF on {self.url}")

        ssrf_targets = [
            "http://169.254.169.254/latest/meta-data/",   # AWS EC2 metadata
            "http://metadata.google.internal/",           # GCP metadata
            "http://localhost/",
            "http://127.0.0.1/",
            "http://0.0.0.0/",
            "http://[::1]/",                              # IPv6 loopback
        ]

        ssrf_params = [
            "url", "redirect", "next", "path", "dest", "destination",
            "image", "file", "src", "source", "host", "target",
            "uri", "page", "feed", "site", "to", "out", "view", "load"
        ]

        indicators = [
            "ami-id", "instance-id", "169.254.169.254",
            "computeMetadata", "root:x:", "localhost",
        ]

        for param in ssrf_params:
            for target in ssrf_targets:
                test_url = f"{self.url}?{param}={target}"
                try:
                    response = self.requestor.get(test_url)
                    if response and any(ind in response.text for ind in indicators):
                        finding = {
                            "type": "Server-Side Request Forgery (SSRF)",
                            "url": test_url,
                            "severity": "Critical",
                            "risk_name": f"SSRF via '{param}' parameter",
                            "impact": (
                                "The server can be forced to make requests to internal resources. "
                                "Risks include: stealing cloud IAM credentials from metadata endpoints, "
                                "accessing internal admin panels, scanning internal network ports, "
                                "and bypassing firewalls."
                            ),
                            "evidence": f"Parameter '{param}'={target} caused the server to reach an internal resource.",
                            "confidence": "High",
                            "solution": [
                                "Validate all user-supplied URLs against a strict allow-list of domains.",
                                "Block outbound requests to private/loopback IPs (RFC 1918) at the firewall level.",
                                "Use IMDSv2 with session-oriented authentication on AWS instances.",
                                "Disable unnecessary server-side HTTP client redirects.",
                                "Implement an egress proxy that filters all outbound connections.",
                            ]
                        }
                        self.vulnerabilities.append(finding)
                        logger.log_risk(
                            vuln_type="SSRF",
                            target=test_url,
                            risk_level="Critical",
                            impact=finding["impact"],
                            evidence=finding["evidence"],
                            confidence="High",
                            solution=finding["solution"]
                        )
                        return self.vulnerabilities
                except Exception as e:
                    logger.error(f"SSRF scanner error: {e}")

        return self.vulnerabilities
