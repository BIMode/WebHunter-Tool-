import requests
import concurrent.futures
from core.utils import logger

class SubdomainEnumerator:
    def __init__(self, domain):
        self.domain = domain
        self.subdomains = set()
        self.session = requests.Session()
        # Set a standard User-Agent so we don't get immediately blocked by APIs
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) WebHunterPro/1.0"
        })

    def run(self):
        logger.info(f"[*] Starting advanced passive subdomain enumeration for {self.domain}...")
        
        # Run all passive sources concurrently
        methods = [
            self._enumerate_crtsh,
            self._enumerate_alienvault,
            self._enumerate_hackertarget,
            self._enumerate_certspotter
        ]
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(methods)) as executor:
            futures = [executor.submit(method) for method in methods]
            concurrent.futures.wait(futures)

        # Log total unique subdomains found
        logger.success(f"[+] Total unique subdomains discovered: {len(self.subdomains)}")
        
        # Note: If you want these subdomains to be injected back into WebHunter Pro
        # for vulnerability scanning, the Engine class would process this returned list.
        return list(self.subdomains)

    def _normalize_and_add(self, sub):
        """Helper to sanitize common garbage out of subdomains"""
        sub = sub.strip().lower()
        if sub.startswith("*."):
            sub = sub[2:]
        if self.domain in sub:
            self.subdomains.add(sub)

    def _enumerate_crtsh(self):
        try:
            url = f"https://crt.sh/?q=%.{self.domain}&output=json"
            response = self.session.get(url, timeout=15)
            if response.status_code == 200:
                count = 0
                for entry in response.json():
                    name_value = entry.get('name_value', '')
                    for sub in name_value.split('\n'):
                        self._normalize_and_add(sub)
                        count += 1
                logger.info(f" [+] CRT.SH found {count} potential domains.")
        except Exception as e:
            logger.debug(f"CRT.sh enumeration failed: {e}")

    def _enumerate_alienvault(self):
        try:
            url = f"https://otx.alienvault.com/api/v1/indicators/domain/{self.domain}/passive_dns"
            response = self.session.get(url, timeout=15)
            if response.status_code == 200:
                data = response.json()
                count = 0
                for entry in data.get('passive_dns', []):
                    sub = entry.get('hostname', '')
                    if sub:
                        self._normalize_and_add(sub)
                        count += 1
                logger.info(f" [+] AlienVault found {count} potential domains.")
        except Exception as e:
            logger.debug(f"AlienVault enumeration failed: {e}")

    def _enumerate_hackertarget(self):
        try:
            url = f"https://api.hackertarget.com/hostsearch/?q={self.domain}"
            response = self.session.get(url, timeout=15)
            if response.status_code == 200:
                lines = response.text.split('\n')
                count = 0
                for line in lines:
                    if ',' in line:
                        sub = line.split(',')[0]
                        self._normalize_and_add(sub)
                        count += 1
                if count > 0:
                    logger.info(f" [+] HackerTarget found {count} potential domains.")
        except Exception as e:
            logger.debug(f"HackerTarget enumeration failed: {e}")

    def _enumerate_certspotter(self):
        try:
            url = f"https://api.certspotter.com/v1/issuances?domain={self.domain}&include_subdomains=true&expand=dns_names"
            response = self.session.get(url, timeout=15)
            if response.status_code == 200:
                count = 0
                for entry in response.json():
                    for name in entry.get('dns_names', []):
                        self._normalize_and_add(name)
                        count += 1
                logger.info(f" [+] CertSpotter found {count} potential domains.")
        except Exception as e:
            logger.debug(f"CertSpotter enumeration failed: {e}")
