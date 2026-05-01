import re
from core.requestor import Requestor
from core.utils import logger


class WebSocketHijackScanner:
    """
    Cross-Site WebSocket Hijacking Scanner.
    Detects WebSocket endpoints and checks for missing Origin validation.
    """
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        self.vulnerabilities = []
        self.technologies = []

    def set_technologies(self, technologies):
        self.technologies = technologies

    def run(self):
        logger.info(f"[*] Testing for WebSocket Hijacking on {self.url}")
        try:
            response = self.requestor.get(self.url)
            if not response:
                return []

            # Look for WebSocket endpoints in JavaScript source
            ws_pattern = re.compile(r'(wss?://[^\s\'"<>]+|new\s+WebSocket\s*\([\'"][^\'"]+[\'"])', re.IGNORECASE)
            ws_endpoints = ws_pattern.findall(response.text)

            if not ws_endpoints:
                # Also check script src tags for JS files that may contain WS
                script_pattern = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)
                scripts = script_pattern.findall(response.text)
                for script in scripts[:3]:  # Check first 3 scripts only
                    if not script.startswith("http"):
                        from urllib.parse import urljoin
                        script = urljoin(self.url, script)
                    try:
                        js_resp = self.requestor.get(script)
                        if js_resp:
                            ws_in_js = ws_pattern.findall(js_resp.text)
                            ws_endpoints.extend(ws_in_js)
                    except Exception:
                        pass

            if ws_endpoints:
                # Now attempt a WebSocket handshake with a forged origin
                forged_origin = "https://evil-attacker.com"
                ws_headers = {
                    "Upgrade": "websocket",
                    "Connection": "Upgrade",
                    "Sec-WebSocket-Version": "13",
                    "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                    "Origin": forged_origin
                }

                # Try upgrading a GET request with WS headers
                ws_target = self.url
                upgrade_response = self.requestor.get(ws_target, headers=ws_headers)

                # If server accepts the upgrade (101) with a forged origin → vulnerable
                if upgrade_response and upgrade_response.status_code in [101, 200]:
                    finding = {
                        "type": "Cross-Site WebSocket Hijacking",
                        "url": self.url,
                        "severity": "High",
                        "risk_name": "WebSocket Endpoint Lacks Origin Validation",
                        "impact": (
                            "An attacker can create a malicious page that initiates a WebSocket connection "
                            "to this server on behalf of a victim. This allows full bidirectional message interception, "
                            "stealing of private real-time data (chats, trading data), and executing actions as the victim."
                        ),
                        "evidence": f"WebSocket endpoint(s) found: {', '.join(ws_endpoints[:3])}. "
                                    f"Server responded {upgrade_response.status_code} to forged Origin: {forged_origin}",
                        "confidence": "Medium",
                        "solution": [
                            "Always validate the 'Origin' header on the server side before accepting WebSocket upgrades.",
                            "Reject WebSocket connections from origins not in your allow-list.",
                            "Use CSRF tokens in the WebSocket handshake URL as a query parameter.",
                            "Require re-authentication for sensitive WebSocket channels.",
                            "Implement TLS (wss://) to prevent MITM on WebSocket traffic.",
                        ]
                    }
                    self.vulnerabilities.append(finding)
                    logger.log_risk(
                        vuln_type="WebSocket Hijacking",
                        target=self.url,
                        risk_level="High",
                        impact=finding["impact"],
                        evidence=finding["evidence"],
                        confidence="Medium",
                        solution=finding["solution"]
                    )
                elif ws_endpoints:
                    # Found endpoints but couldn't confirm — report as informational
                    finding = {
                        "type": "Cross-Site WebSocket Hijacking",
                        "url": self.url,
                        "severity": "Low",
                        "risk_name": "WebSocket Endpoint Detected — Manual Review Required",
                        "impact": "WebSocket endpoints found. If Origin validation is missing, Cross-Site WebSocket Hijacking is possible.",
                        "evidence": f"WebSocket endpoint(s) found in source: {', '.join(set(ws_endpoints[:5]))}",
                        "confidence": "Low",
                        "solution": [
                            "Manually verify that the server validates the Origin header for WebSocket connections.",
                            "Review server-side WebSocket handler for origin checks.",
                        ]
                    }
                    self.vulnerabilities.append(finding)

        except Exception as e:
            logger.error(f"WebSocket hijacking scanner error: {e}")

        return self.vulnerabilities
