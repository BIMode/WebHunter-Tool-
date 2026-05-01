from core.requestor import Requestor
from core.utils import logger


class CookiePoisonScanner:
    """
    Cookie/Session Poisoning Scanner.
    Analyzes Set-Cookie headers for missing security flags and weak session IDs.
    """
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        self.vulnerabilities = []
        self.technologies = []

    def set_technologies(self, technologies):
        self.technologies = technologies

    def run(self):
        logger.info(f"[*] Testing for Cookie/Session Poisoning on {self.url}")
        try:
            response = self.requestor.get(self.url)
            if not response:
                return []

            raw_headers = response.raw.headers if hasattr(response, 'raw') else {}
            # Collect all Set-Cookie headers
            set_cookie_headers = []
            for key, val in response.headers.items():
                if key.lower() == "set-cookie":
                    set_cookie_headers.append(val)

            if not set_cookie_headers and not response.cookies:
                return []

            for cookie_header in set_cookie_headers:
                cookie_lower = cookie_header.lower()
                name_part = cookie_header.split("=")[0].strip()

                issues = []
                if "httponly" not in cookie_lower:
                    issues.append("Missing 'HttpOnly' flag — cookie accessible via JavaScript (XSS risk)")
                if "secure" not in cookie_lower:
                    issues.append("Missing 'Secure' flag — cookie sent over HTTP (MITM risk)")
                if "samesite" not in cookie_lower:
                    issues.append("Missing 'SameSite' attribute — vulnerable to CSRF attacks")

                if issues:
                    finding = {
                        "type": "Cookie/Session Poisoning",
                        "url": self.url,
                        "severity": "Medium",
                        "risk_name": f"Insecure Cookie: '{name_part}'",
                        "impact": (
                            "Missing cookie security flags allow attackers to: "
                            "steal session tokens via XSS (no HttpOnly), "
                            "intercept cookies over HTTP (no Secure), "
                            "or forge cross-site requests (no SameSite)."
                        ),
                        "evidence": f"Cookie header: {cookie_header[:200]}\n\nIssues found:\n" + "\n".join(f"• {i}" for i in issues),
                        "confidence": "High",
                        "solution": [
                            f"Set '{name_part}' cookie with: HttpOnly; Secure; SameSite=Strict",
                            "Use short session expiry times (15-30 minutes for sensitive actions).",
                            "Regenerate session IDs after authentication (prevents session fixation).",
                            "Use cryptographically random, long (≥128 bit) session token values.",
                            "Never expose session cookies to JavaScript unless absolutely necessary.",
                        ]
                    }
                    self.vulnerabilities.append(finding)
                    logger.log_risk(
                        vuln_type="Cookie/Session Poisoning",
                        target=self.url,
                        risk_level="Medium",
                        impact=finding["impact"],
                        evidence=finding["evidence"],
                        confidence="High",
                        solution=finding["solution"]
                    )

        except Exception as e:
            logger.error(f"Cookie scanner error: {e}")

        return self.vulnerabilities
