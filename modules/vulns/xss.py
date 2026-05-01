from core.requestor import Requestor
from core.payload_engine import PayloadEngine
from core.context_analyzer import ContextAnalyzer
from core.utils import logger

class XSSScanner:
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        # Initialize lazily in run() to catch the injected waf flag
        self.payload_engine = None 
        self.analyzer = ContextAnalyzer()
        self.vulnerabilities = []
        self.waf_detected = False

    def run(self):
        logger.info(f"Testing for XSS on {self.url}")
        
        # Instantiate payload engine now that engine.py has injected the waf flag
        self.payload_engine = PayloadEngine(waf_detected=self.waf_detected)
        payloads = self.payload_engine.get_payloads("xss")
        
        for payload in payloads:
            # Test GET parameter injection
            target_url = f"{self.url}{payload}"
            response = self.requestor.get(target_url)
            
            analysis = self.analyzer.analyze_response(response, payload=payload)
            if analysis.get("reflections"):
                risk_level = "High"
                risk_name = "Reflected Cross-Site Scripting (XSS)"
                impact = "Attacker can execute malicious scripts in the victim's browser, leading to session hijacking, defacement, or redirection."
                evidence = str(analysis["reflections"])
                confidence = "Medium"
                solution = [
                    "Context-aware output encoding (HTML, JavaScript, CSS, URL).",
                    "Implement Content Security Policy (CSP).",
                    "Validate and sanitize input on arrival."
                ]

                logger.log_risk(
                    vuln_type="Cross-Site Scripting (XSS)",
                    target=target_url,
                    risk_level=risk_level,
                    impact=impact,
                    evidence=evidence,
                    confidence=confidence,
                    solution=solution
                )

                self.vulnerabilities.append({
                    "type": "Cross-Site Scripting (XSS)",
                    "url": target_url,
                    "severity": risk_level,
                    "risk_name": risk_name,
                    "impact": impact,
                    "evidence": evidence,
                    "confidence": confidence,
                    "solution": solution
                })

        return self.vulnerabilities
