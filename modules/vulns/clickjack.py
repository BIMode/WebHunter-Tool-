from core.requestor import Requestor
from core.utils import logger


class ClickjackScanner:
    """
    Clickjacking Scanner.
    Checks for missing X-Frame-Options and CSP frame-ancestors directive.
    Generates a live Proof-of-Concept iframe snippet.
    """
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        self.vulnerabilities = []
        self.technologies = []

    def set_technologies(self, technologies):
        self.technologies = technologies

    def run(self):
        logger.info(f"[*] Testing for Clickjacking on {self.url}")
        try:
            response = self.requestor.get(self.url)
            if not response:
                return []

            headers = {k.lower(): v for k, v in response.headers.items()}
            xfo = headers.get("x-frame-options", "")
            csp = headers.get("content-security-policy", "")

            missing_xfo = not xfo or xfo.strip() == ""
            missing_fa = "frame-ancestors" not in csp

            if missing_xfo and missing_fa:
                poc_html = (
                    f"<html><body>"
                    f"<h1>PoC: Clickjacking on {self.url}</h1>"
                    f'<iframe src="{self.url}" width="800" height="600" style="opacity:0.5; position:absolute; top:0; left:0;"></iframe>'
                    f"<button style='position:absolute; top:100px; left:100px;'>Click Here to Win!</button>"
                    f"</body></html>"
                )
                finding = {
                    "type": "Clickjacking Attack",
                    "url": self.url,
                    "severity": "Medium",
                    "risk_name": "Missing X-Frame-Options / CSP frame-ancestors",
                    "impact": (
                        "Attacker can embed the target page in a transparent iframe over a fake button. "
                        "Victims click the real site's buttons (e.g., confirm, submit, delete account) "
                        "without realizing it — enabling unauthorized actions."
                    ),
                    "evidence": f"X-Frame-Options: '{xfo or 'Missing'}' | CSP frame-ancestors: {'Not set'}",
                    "confidence": "High",
                    "solution": [
                        "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' on the web server.",
                        "Add 'frame-ancestors none' or 'frame-ancestors self' to Content-Security-Policy.",
                        "Use frame-busting JavaScript as an additional layer of defense.",
                        "Regularly audit HTTP response headers using security scanning tools.",
                    ],
                    "poc": poc_html
                }
                self.vulnerabilities.append(finding)
                logger.log_risk(
                    vuln_type="Clickjacking",
                    target=self.url,
                    risk_level="Medium",
                    impact=finding["impact"],
                    evidence=finding["evidence"],
                    confidence="High",
                    solution=finding["solution"]
                )
        except Exception as e:
            logger.error(f"Clickjacking scanner error: {e}")

        return self.vulnerabilities
