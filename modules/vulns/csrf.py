import re
from core.requestor import Requestor
from core.utils import logger

class CSRFScanner:
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        self.vulnerabilities = []

    def run(self):
        logger.info(f"Testing for CSRF on {self.url}")
        response = self.requestor.get(self.url)
        if not response:
            return []

        # Find forms
        forms = re.findall(r'<form.*?>.*?</form>', response.text, re.DOTALL | re.IGNORECASE)
        for form in forms:
            if "csrf" not in form.lower() and "token" not in form.lower():
                risk_level = "Medium"
                risk_name = "Missing Anti-CSRF Token"
                impact = "Attacker can force authenticated users to perform unwanted actions (e.g., password change, fund transfer)."
                evidence = form[:100] + "..."
                confidence = "Medium"
                solution = [
                    "Implement anti-CSRF tokens in all state-changing forms.",
                    "Use SameSite cookie attribute (Strict or Lax).",
                    "Verify Origin and Referer headers."
                ]

                logger.log_risk(
                    vuln_type="Cross-Site Request Forgery (CSRF)",
                    target=self.url,
                    risk_level=risk_level,
                    impact=impact,
                    evidence=evidence,
                    confidence=confidence,
                    solution=solution
                )

                self.vulnerabilities.append({
                    "type": "Cross-Site Request Forgery (CSRF)",
                    "url": self.url,
                    "severity": risk_level,
                    "risk_name": risk_name,
                    "impact": impact,
                    "evidence": evidence,
                    "confidence": confidence,
                    "solution": solution
                })

        return self.vulnerabilities
