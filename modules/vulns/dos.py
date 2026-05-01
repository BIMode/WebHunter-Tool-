import time
from core.requestor import Requestor
from core.utils import logger


class DoSDetector:
    """
    Denial-of-Service (DoS) Detection Module.
    Checks for rate limiting controls and identifies ReDoS-prone endpoints.
    """
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        self.vulnerabilities = []
        self.technologies = []

    def set_technologies(self, technologies):
        self.technologies = technologies

    def run(self):
        logger.info(f"[*] Testing for DoS Vulnerability indicators on {self.url}")
        self._check_rate_limiting()
        self._check_redos()
        return self.vulnerabilities

    def _check_rate_limiting(self):
        """Check if the server uses proper rate-limiting headers."""
        try:
            response = self.requestor.get(self.url)
            if not response:
                return

            headers_lower = {k.lower(): v for k, v in response.headers.items()}
            rate_limit_headers = [
                "x-ratelimit-limit", "x-rate-limit-limit",
                "ratelimit-limit", "retry-after", "x-ratelimit-remaining"
            ]

            has_rate_limit = any(h in headers_lower for h in rate_limit_headers)

            if not has_rate_limit:
                # Send 5 quick requests to confirm no rate limiting
                status_codes = []
                for _ in range(5):
                    r = self.requestor.get(self.url)
                    if r:
                        status_codes.append(r.status_code)

                # If all 5 succeed with 200, likely no rate limiting
                if status_codes.count(200) == 5:
                    finding = {
                        "type": "Denial-of-Service (DoS) — No Rate Limiting",
                        "url": self.url,
                        "severity": "Medium",
                        "risk_name": "Missing Rate Limiting Controls",
                        "impact": (
                            "Without rate limiting, an attacker can flood the server with thousands of requests "
                            "per second, consuming CPU/memory resources and making the service unavailable to "
                            "legitimate users (Application-layer DoS / HTTP Flood attack)."
                        ),
                        "evidence": "No rate-limiting headers found (X-RateLimit-Limit, Retry-After, etc.). "
                                    "5 consecutive rapid requests all returned HTTP 200.",
                        "confidence": "Medium",
                        "solution": [
                            "Implement rate limiting at the web server or application layer (e.g., Nginx limit_req).",
                            "Use a CDN/WAF with built-in DDoS protection (Cloudflare, AWS Shield).",
                            "Add CAPTCHA challenges for repeated/automated requests.",
                            "Set connection limits per IP on your load balancer.",
                            "Return 429 Too Many Requests with a Retry-After header when limits are exceeded.",
                        ]
                    }
                    self.vulnerabilities.append(finding)
                    logger.log_risk(
                        vuln_type="DoS — No Rate Limiting",
                        target=self.url,
                        risk_level="Medium",
                        impact=finding["impact"],
                        evidence=finding["evidence"],
                        confidence="Medium",
                        solution=finding["solution"]
                    )
        except Exception as e:
            logger.error(f"DoS rate-limit check error: {e}")

    def _check_redos(self):
        """Test for RegEx Denial-of-Service via specially crafted inputs."""
        try:
            # ReDoS payloads: these trigger catastrophic backtracking in vulnerable regexes
            redos_payloads = [
                "a" * 1000 + "!",
                "(" * 100 + "a" + ")" * 100,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!",
            ]

            params = ["q", "search", "query", "email", "username", "input"]

            baseline = self.requestor.get(self.url)
            baseline_time = baseline.elapsed.total_seconds() if baseline else 0.5

            for param in params:
                for payload in redos_payloads:
                    test_url = f"{self.url}?{param}={payload}"
                    t1 = time.time()
                    r = self.requestor.get(test_url)
                    elapsed = time.time() - t1

                    # If response is 5x slower than baseline, suspect ReDoS
                    if elapsed > max(baseline_time * 5, 3):
                        finding = {
                            "type": "Denial-of-Service (DoS) — ReDoS",
                            "url": test_url,
                            "severity": "High",
                            "risk_name": f"RegEx DoS via '{param}' parameter",
                            "impact": (
                                "A specially crafted input causes the server-side RegEx engine to take "
                                "exponential time to process (catastrophic backtracking). A single malicious "
                                "request can spike CPU to 100%, making the server unresponsive."
                            ),
                            "evidence": f"Parameter '{param}' with long/special input caused {elapsed:.2f}s response (baseline: {baseline_time:.2f}s)",
                            "confidence": "Medium",
                            "solution": [
                                "Audit all server-side regular expressions for catastrophic backtracking.",
                                "Use safe regex libraries or engines with linear-time matching (RE2).",
                                "Set input length limits before passing data to regex.",
                                "Use static analysis tools (ReDoS checkers) on your codebase.",
                                "Implement request timeouts to limit damage from ReDoS attacks.",
                            ]
                        }
                        self.vulnerabilities.append(finding)
                        logger.log_risk(
                            vuln_type="ReDoS",
                            target=test_url,
                            risk_level="High",
                            impact=finding["impact"],
                            evidence=finding["evidence"],
                            confidence="Medium",
                            solution=finding["solution"]
                        )
                        return
        except Exception as e:
            logger.error(f"ReDoS check error: {e}")
