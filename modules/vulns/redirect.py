from core.requestor import Requestor
from core.utils import logger
from urllib.parse import urlparse


class RedirectScanner:
    """
    Unvalidated Redirects and Forwards Scanner.
    Tests if URL parameters can redirect users to external attacker-controlled domains.
    """
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        self.vulnerabilities = []
        self.technologies = []

    def set_technologies(self, technologies):
        self.technologies = technologies

    def run(self):
        logger.info(f"[*] Testing for Unvalidated Redirects on {self.url}")

        # Common redirect parameter names
        redirect_params = [
            "redirect", "redirect_to", "redirect_url", "next", "url",
            "return", "return_to", "returnUrl", "redir", "goto",
            "dest", "destination", "forward", "target", "link",
            "continue", "out", "go", "returnTo", "callback"
        ]

        # Attacker-controlled test domain for redirect detection
        evil_domain = "https://evil.com"
        bypass_variants = [
            evil_domain,
            f"//{evil_domain[8:]}",          # Protocol-relative
            f"//evil.com@{urlparse(self.url).netloc}",  # Authority bypass
            f"%2F%2Fevil.com",               # URL-encoded //
            f"https:evil.com",               # Missing slash
        ]

        original_domain = urlparse(self.url).netloc

        for param in redirect_params:
            for variant in bypass_variants:
                test_url = f"{self.url}?{param}={variant}"
                try:
                    # Do NOT follow redirects — check if the location header points out
                    response = self.requestor.get(test_url, allow_redirects=False)
                    if response:
                        location = response.headers.get("Location", "")
                        # Check if redirect goes to a different domain
                        if location and original_domain not in location and (
                            "evil.com" in location or "http" in location
                        ):
                            finding = {
                                "type": "Unvalidated Redirect & Forward",
                                "url": test_url,
                                "severity": "Medium",
                                "risk_name": f"Open Redirect via '{param}' parameter",
                                "impact": (
                                    "Attacker can craft a link that appears to be from your trusted site "
                                    "but redirects victims to a phishing/malware page. "
                                    "This enables phishing attacks with high user trust."
                                ),
                                "evidence": f"Redirect detected: '{param}={variant}' → Location: {location}",
                                "confidence": "High",
                                "solution": [
                                    "Avoid using user-supplied data to construct redirect URLs.",
                                    "If redirects are needed, use a mapping (ID-to-URL) approach instead of raw URLs.",
                                    "Validate the redirect target against a strict allow-list of internal paths.",
                                    "Reject all URLs that do not belong to your application's domain.",
                                    "Display a warning page before redirecting users to external sites.",
                                ]
                            }
                            self.vulnerabilities.append(finding)
                            logger.log_risk(
                                vuln_type="Unvalidated Redirect",
                                target=test_url,
                                risk_level="Medium",
                                impact=finding["impact"],
                                evidence=finding["evidence"],
                                confidence="High",
                                solution=finding["solution"]
                            )
                            return self.vulnerabilities
                except Exception as e:
                    logger.error(f"Redirect scanner error: {e}")

        return self.vulnerabilities
