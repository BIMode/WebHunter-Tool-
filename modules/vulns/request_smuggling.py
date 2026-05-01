from core.requestor import Requestor
from core.utils import logger


class RequestSmugglingScanner:
    """
    HTTP Request Smuggling / H2C Smuggling Scanner.
    Tests server response to ambiguous Transfer-Encoding headers.
    """
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        self.vulnerabilities = []
        self.technologies = []

    def set_technologies(self, technologies):
        self.technologies = technologies

    def run(self):
        logger.info(f"[*] Testing for HTTP Request Smuggling on {self.url}")
        try:
            # CL.TE attack: Content-Length says body is longer than Transfer-Encoding chunk
            # A vulnerable server processes Content-Length first; proxy processes TE first
            # This creates a de-sync where a leftover "G" poisons the next request
            smuggle_headers_cl_te = {
                "Content-Length": "6",
                "Transfer-Encoding": "chunked",
                "Content-Type": "application/x-www-form-urlencoded",
            }
            smuggle_body_cl_te = "0\r\n\r\nG"  # Malformed chunk + leftover byte

            # TE.CL attack: flipped
            smuggle_headers_te_cl = {
                "Transfer-Encoding": "chunked",
                "Content-Length": "4",
                "Content-Type": "application/x-www-form-urlencoded",
            }
            smuggle_body_te_cl = "1\r\nZ\r\n0\r\n\r\n"

            # H2C upgrade probe
            h2c_headers = {
                "Connection": "Upgrade, HTTP2-Settings",
                "Upgrade": "h2c",
                "HTTP2-Settings": "AAMAAABkAAQAAP__",
            }

            indicators = {
                "timeout": False,
                "501": False,
                "desync": False,
            }

            import time

            # CL.TE probe
            t1 = time.time()
            r1 = self.requestor.post(self.url, data=smuggle_body_cl_te, headers=smuggle_headers_cl_te)
            elapsed = time.time() - t1

            # If the server hangs for >5s, it's likely waiting for the rest of the chunk
            if elapsed > 5:
                indicators["timeout"] = True
            if r1 and r1.status_code == 501:
                indicators["501"] = True

            # H2C probe
            r2 = self.requestor.get(self.url, headers=h2c_headers)
            if r2 and r2.status_code in [101, 426]:
                indicators["desync"] = True

            if any(indicators.values()):
                evidence_parts = []
                if indicators["timeout"]:
                    evidence_parts.append(f"CL.TE probe caused a {elapsed:.1f}s server hang (expected ~0s)")
                if indicators["501"]:
                    evidence_parts.append("Server returned 501 Not Implemented for chunked request — possible TE conflict")
                if indicators["desync"]:
                    evidence_parts.append("Server responded to H2C Upgrade probe with 101/426 — HTTP/2 cleartext possible")

                finding = {
                    "type": "HTTP Request Smuggling (H2C)",
                    "url": self.url,
                    "severity": "High",
                    "risk_name": "HTTP Desync / H2C Smuggling Attack",
                    "impact": (
                        "Request smuggling allows an attacker to bypass security controls (WAF, auth proxies), "
                        "poison the request queue of other users, steal credentials/cookies of other sessions, "
                        "or achieve cache poisoning by inserting malicious responses."
                    ),
                    "evidence": "\n".join(evidence_parts),
                    "confidence": "Medium",
                    "solution": [
                        "Ensure front-end and back-end servers agree on a single transfer encoding method.",
                        "Disable Transfer-Encoding: chunked support on the back-end server if not needed.",
                        "Use HTTP/2 end-to-end and disable HTTP/1.1 fallback where possible.",
                        "Apply WAF rules to detect and block malformed Transfer-Encoding headers.",
                        "Keep all web server/proxy software updated to patched versions.",
                    ]
                }
                self.vulnerabilities.append(finding)
                logger.log_risk(
                    vuln_type="HTTP Request Smuggling",
                    target=self.url,
                    risk_level="High",
                    impact=finding["impact"],
                    evidence=finding["evidence"],
                    confidence="Medium",
                    solution=finding["solution"]
                )
        except Exception as e:
            logger.error(f"Request smuggling scanner error: {e}")

        return self.vulnerabilities
