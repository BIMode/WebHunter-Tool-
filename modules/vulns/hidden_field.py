from core.requestor import Requestor
from core.utils import logger

try:
    from bs4 import BeautifulSoup
    BS4_AVAILABLE = True
except ImportError:
    BS4_AVAILABLE = False


class HiddenFieldScanner:
    """
    Hidden Field Manipulation Scanner.
    Parses HTML for hidden input fields that may contain sensitive or manipulable data.
    """
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        self.vulnerabilities = []
        self.technologies = []

    def set_technologies(self, technologies):
        self.technologies = technologies

    def run(self):
        logger.info(f"[*] Testing for Hidden Field Manipulation on {self.url}")
        try:
            response = self.requestor.get(self.url)
            if not response:
                return []

            # Target field names that are dangerous if client-controlled
            sensitive_names = [
                "price", "total", "amount", "cost", "discount", "qty", "quantity",
                "role", "admin", "is_admin", "user_id", "userid", "account_id",
                "balance", "credit", "points", "level", "group", "permission",
                "status", "active", "verified", "email_verified",
            ]

            found_fields = []
            if BS4_AVAILABLE:
                soup = BeautifulSoup(response.text, "html.parser")
                hidden_inputs = soup.find_all("input", attrs={"type": "hidden"})
                for inp in hidden_inputs:
                    name = (inp.get("name") or "").lower()
                    value = inp.get("value", "")
                    if any(s in name for s in sensitive_names):
                        found_fields.append(f"name='{name}' value='{value}'")
            else:
                # Regex fallback if BeautifulSoup not available
                import re
                pattern = re.compile(
                    r'<input[^>]+type=["\']hidden["\'][^>]*>', re.IGNORECASE
                )
                for match in pattern.findall(response.text):
                    for name_kw in sensitive_names:
                        if name_kw in match.lower():
                            found_fields.append(match[:200])

            if found_fields:
                finding = {
                    "type": "Hidden Field Manipulation",
                    "url": self.url,
                    "severity": "High",
                    "risk_name": "Client-Side Trust of Hidden Form Fields",
                    "impact": (
                        "Server blindly trusts hidden form field values sent by the client. "
                        "An attacker can modify these fields (via browser developer tools or a proxy) "
                        "to change prices, escalate privileges, alter account roles, or tamper with business logic."
                    ),
                    "evidence": "Sensitive hidden fields found:\n" + "\n".join(found_fields),
                    "confidence": "High",
                    "solution": [
                        "Never trust hidden form fields for server-side business logic decisions.",
                        "Keep sensitive values (price, role, discount) server-side in the user's session.",
                        "Validate all form submissions server-side regardless of hidden field values.",
                        "Use server-side product/price lookups by ID instead of sending prices in forms.",
                        "Implement digital signatures on critical form data to detect tampering.",
                    ]
                }
                self.vulnerabilities.append(finding)
                logger.log_risk(
                    vuln_type="Hidden Field Manipulation",
                    target=self.url,
                    risk_level="High",
                    impact=finding["impact"],
                    evidence=finding["evidence"],
                    confidence="High",
                    solution=finding["solution"]
                )
        except Exception as e:
            logger.error(f"Hidden field scanner error: {e}")

        return self.vulnerabilities
