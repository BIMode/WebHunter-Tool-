from core.requestor import Requestor
from core.utils import logger

class HeaderScanner:
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        self.vulnerabilities = []
        self.security_headers = [
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Strict-Transport-Security",
            "Referrer-Policy",
            "Permissions-Policy"
        ]

    def run(self):
        logger.info(f"Checking security headers on {self.url}")
        response = self.requestor.get(self.url)
        if not response:
            return []

        for header in self.security_headers:
            if header not in response.headers:
                risk_level = "Low"
                risk_name = f"Missing Security Header: {header}"
                impact = "Increases attack surface for XSS, Clickjacking, or other client-side attacks."
                evidence = "Header not found in response"
                confidence = "High"
                solution = [
                    f"Configure the web server to send the {header} header.",
                    "Ensure the header value is configured securely."
                ]

                logger.log_risk(
                    vuln_type="Missing Security Header",
                    target=self.url,
                    risk_level=risk_level,
                    impact=impact,
                    evidence=evidence,
                    confidence=confidence,
                    solution=solution
                )

                self.vulnerabilities.append({
                    "type": "Missing Security Header",
                    "url": self.url,
                    "severity": risk_level,
                    "risk_name": risk_name,
                    "impact": impact,
                    "evidence": evidence,
                    "confidence": confidence,
                    "solution": solution
                })

        return self.vulnerabilities
