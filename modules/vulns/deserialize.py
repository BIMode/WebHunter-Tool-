import base64
import pickle
from core.requestor import Requestor
from core.utils import logger


class DeserializationScanner:
    """
    Insecure Deserialization Scanner.
    Fingerprints response cookies and headers for serialized objects.
    """
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        self.vulnerabilities = []
        self.technologies = []

    def set_technologies(self, technologies):
        self.technologies = technologies

    def run(self):
        logger.info(f"[*] Testing for Insecure Deserialization on {self.url}")

        try:
            response = self.requestor.get(self.url)
            if not response:
                return []

            # --- Cookie Fingerprinting ---
            for cookie_name, cookie_value in response.cookies.items():
                # Try base64 decoding first
                try:
                    padding = "=" * (4 - len(cookie_value) % 4)
                    decoded = base64.b64decode(cookie_value + padding).decode("latin-1")

                    # PHP serialized: starts with 'O:', 'a:', 's:' etc.
                    if decoded[:2] in ["O:", "a:", "s:"] or ":{" in decoded:
                        self._report(
                            evidence=f"Cookie '{cookie_name}' contains a PHP serialized object: {cookie_value[:100]}"
                        )
                    # Java: magic bytes 0xAC 0xED
                    if decoded[:2] == "\xac\xed":
                        self._report(
                            evidence=f"Cookie '{cookie_name}' contains Java serialized data (0xACED magic bytes detected)."
                        )
                    # Python pickle hint
                    if "\x80\x04" in decoded or "\x80\x02" in decoded:
                        self._report(
                            evidence=f"Cookie '{cookie_name}' may contain a Python pickle payload."
                        )
                except Exception:
                    pass

            # --- Header-based probe (safe no-op Python pickle) ---
            class NoopPayload:
                def __reduce__(self):
                    import os
                    return (os.system, ("",))  # No-op: empty command

            safe_payload = base64.b64encode(pickle.dumps(NoopPayload())).decode()
            probe_headers = {
                "X-Object-Data": safe_payload,
                "Cookie": f"data={safe_payload}"
            }
            probe = self.requestor.get(self.url, headers=probe_headers)
            if probe and probe.status_code == 500:
                self._report(
                    evidence="Server returned HTTP 500 after receiving a serialized object payload in headers — deserialization error triggered."
                )

        except Exception as e:
            logger.error(f"Deserialization scanner error: {e}")

        return self.vulnerabilities

    def _report(self, evidence):
        finding = {
            "type": "Insecure Deserialization",
            "url": self.url,
            "severity": "Critical",
            "risk_name": "Insecure Deserialization (OWASP A08)",
            "impact": (
                "Attackers can forge or tamper serialized objects to achieve Remote Code Execution (RCE), "
                "privilege escalation, replay attacks, or inject malicious data into application state. "
                "This is in the OWASP Top 10 and CEH as an extremely critical finding."
            ),
            "evidence": evidence,
            "confidence": "Medium",
            "solution": [
                "Never deserialize data from untrusted sources without strict validation.",
                "Implement object allow-lists (whitelist classes permitted to be deserialized).",
                "Add integrity checks (HMAC/digital signatures) to all serialized tokens.",
                "Use safe data formats (JSON, XML with tight schema) instead of binary serialization.",
                "For Java: Use SerialKiller, NotSoSerial, or Java Agent-based defenses.",
                "For PHP: Avoid using unserialize() on user input; use JSON instead.",
                "Log all deserialization exceptions as high-priority security events.",
            ]
        }
        self.vulnerabilities.append(finding)
        logger.log_risk(
            vuln_type="Insecure Deserialization",
            target=self.url,
            risk_level="Critical",
            impact=finding["impact"],
            evidence=evidence,
            confidence="Medium",
            solution=finding["solution"]
        )
