from core.requestor import Requestor
from core.payload_engine import PayloadEngine
from core.utils import logger

class SSTIScanner:
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        # Initialize lazily in run() to catch the injected waf flag
        self.payload_engine = None 
        self.vulnerabilities = []
        self.technologies = []
        self.waf_detected = False

    def set_technologies(self, technologies):
        self.technologies = technologies

    def run(self):
        logger.info(f"Testing for SSTI on {self.url}")
        
        # Instantiate payload engine now that engine.py has injected the waf flag
        self.payload_engine = PayloadEngine(waf_detected=self.waf_detected)
        payloads = self.payload_engine.get_payloads("ssti")
        
        for payload in payloads:
            # Smart Scan Logic: Prioritize based on template engine
            is_jinja = any("Flask" in t for t in self.technologies)
            is_django = any("Django" in t for t in self.technologies)
            
            # Prioritize payloads (in this case, we just show logic)
            if is_jinja and "{{" not in payload:
                continue # Skip non-jinja looking payloads if we know it's Jinja
            
            target_url = f"{self.url}{payload}"
            response = self.requestor.get(target_url)
            
            if response:
                # Check for evaluation (e.g., 7*7 = 49)
                if "49" in response.text and "7*7" not in response.text:
                    risk_level = "Critical"
                    risk_name = "Server-Side Template Injection (SSTI)"
                    impact = "Attacker can inject malicious template directives, leading to Remote Code Execution (RCE) or sensitive data exposure."
                    evidence = "Expression 7*7 evaluated to 49"
                    confidence = "High"
                    solution = [
                        "Avoid passing user input directly to templates.",
                        "Use a sandbox environment for template rendering.",
                        "Sanitize input before passing it to the template engine."
                    ]

                    logger.log_risk(
                        vuln_type="Server-Side Template Injection (SSTI)",
                        target=target_url,
                        risk_level=risk_level,
                        impact=impact,
                        evidence=evidence,
                        confidence=confidence,
                        solution=solution
                    )

                    self.vulnerabilities.append({
                        "type": "Server-Side Template Injection (SSTI)",
                        "url": target_url,
                        "severity": risk_level,
                        "risk_name": risk_name,
                        "impact": impact,
                        "evidence": evidence,
                        "confidence": confidence,
                        "solution": solution
                    })

        return self.vulnerabilities
