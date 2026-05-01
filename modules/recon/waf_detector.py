import requests
from core.requestor import Requestor
from core.utils import logger

class WAFDetector:
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        self.detected_waf = None

    def run(self):
        logger.info(f"Checking for Web Application Firewalls (WAF) on {self.url}...")
        
        # We send a blatanly malicious request designed to trigger a WAF block
        malicious_endpoint = f"{self.url.rstrip('/')}/?q=<script>alert('XSS_WAF_TEST')</script>&cmd=../../../etc/passwd"
        
        try:
            response = self.requestor.get(malicious_endpoint, allow_redirects=True)
            if not response:
                return None
                
            status = response.status_code
            headers = str(response.headers).lower()
            body = response.text.lower()
            
            # WAF Fingerprints
            if "cloudflare" in headers or "cf-ray" in headers or "cloudflare" in body:
                self.detected_waf = "Cloudflare"
            elif "x-amz-cf-id" in headers or "aws waf" in body or status == 403 and "amazon" in headers:
                self.detected_waf = "AWS WAF"
            elif "imperva" in headers or "incapsula" in headers or "x-iinfo" in headers:
                self.detected_waf = "Imperva / Incapsula"
            elif "f5" in headers or "big-ip" in headers or "x-wa-info" in headers:
                self.detected_waf = "F5 BIG-IP"
            elif "mod_security" in headers or "modsecurity" in body or "forbidden" in body and status in [403, 406]:
                # Heuristic fallback if it blocks a blatant XSS payload with a generic 403 Forbidden
                self.detected_waf = "ModSecurity / Generic WAF"
                
            if self.detected_waf:
                logger.warn(f"[!!] WAF Detecton Event: Target is protected by {self.detected_waf}!")
                return [{"type": "WAF", "name": self.detected_waf}]
            else:
                logger.info("[+] No WAF detected. The target appears to be directly exposed.")
                return []
                
        except Exception as e:
            logger.error(f"WAF Detection failed: {e}")
            return []
