from core.requestor import Requestor
from core.utils import logger


class XSPAScanner:
    """
    Cross-Site Port Attack (XSPA) Scanner.
    Uses SSRF-like techniques to probe internal ports and services.
    """
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        self.vulnerabilities = []
        self.technologies = []

    def set_technologies(self, technologies):
        self.technologies = technologies

    def run(self):
        logger.info(f"[*] Testing for Cross-Site Port Attack (XSPA) on {self.url}")

        # Internal hosts to probe
        internal_hosts = ["127.0.0.1", "localhost", "0.0.0.0"]
        # Common sensitive service ports
        ports = {
            22: "SSH",
            23: "Telnet",
            80: "HTTP (Internal)",
            3306: "MySQL",
            5432: "PostgreSQL",
            6379: "Redis",
            8080: "Internal HTTP",
            27017: "MongoDB",
            9200: "Elasticsearch",
            2181: "Zookeeper",
        }

        # URL params that might trigger SSRF/XSPA
        probe_params = ["url", "src", "target", "host", "path", "dest", "image"]

        for param in probe_params:
            for host in internal_hosts:
                for port, service in ports.items():
                    probe_url = f"{self.url}?{param}=http://{host}:{port}/"
                    try:
                        response = self.requestor.get(probe_url)
                        if response:
                            # Open port indicators: fast response, non-connection-refused content
                            if response.elapsed.total_seconds() < 2 and response.status_code not in [0]:
                                # Detect service banners or internal content
                                if any(x in response.text.lower() for x in [
                                    "mysql", "postgres", "redis", "mongodb", "elastic",
                                    "welcome", "dashboard", "login", "admin"
                                ]):
                                    finding = {
                                        "type": "Cross-Site Port Attack (XSPA)",
                                        "url": probe_url,
                                        "severity": "High",
                                        "risk_name": f"Internal {service} port {port} accessible via XSPA",
                                        "impact": (
                                            f"The server can be used as a proxy to reach internal port {port} ({service}). "
                                            "This allows attackers to fingerprint and attack internal services, "
                                            "dump database contents, or access internal APIs not exposed to the internet."
                                        ),
                                        "evidence": f"Parameter '{param}' → http://{host}:{port}/ responded with service indicators.",
                                        "confidence": "Medium",
                                        "solution": [
                                            "Block all server-side requests to internal/private IP ranges.",
                                            "Implement network-level segmentation between web and database tiers.",
                                            "Use an outbound proxy with strict allow-listing for web server outbound calls.",
                                            "Require authentication on all internal services (never run unauthenticated Redis/MongoDB).",
                                            "Monitor and alert on unexpected outbound connections from web servers.",
                                        ]
                                    }
                                    self.vulnerabilities.append(finding)
                                    logger.log_risk(
                                        vuln_type="XSPA",
                                        target=probe_url,
                                        risk_level="High",
                                        impact=finding["impact"],
                                        evidence=finding["evidence"],
                                        confidence="Medium",
                                        solution=finding["solution"]
                                    )
                                    return self.vulnerabilities
                    except Exception:
                        pass  # Connection refused = port likely closed

        return self.vulnerabilities
