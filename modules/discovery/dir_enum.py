import concurrent.futures
from core.requestor import Requestor
from core.utils import logger

class DirectoryEnumerator:
    def __init__(self, url, wordlist=None, extensions=None):
        self.url = url
        self.wordlist = wordlist if wordlist else ["admin", "login", "dashboard", "api", "config", "backup"]
        self.extensions = extensions if extensions else ["php", "html", "js", "txt", "json"]
        self.requestor = Requestor()
        self.found_dirs = []
        self.vulnerabilities = []

    def run(self):
        logger.info(f"Starting directory enumeration for {self.url}")
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            futures = []
            for word in self.wordlist:
                futures.append(executor.submit(self.check_path, word))
                for ext in self.extensions:
                    futures.append(executor.submit(self.check_path, f"{word}.{ext}"))

            for future in concurrent.futures.as_completed(futures):
                pass # Results are handled in check_path

        # We return a dict combining raw discovery data and formal vulnerability alerts
        return {
            "discovery": self.found_dirs,
            "vulnerabilities": self.vulnerabilities
        }

    def check_path(self, path):
        full_url = f"{self.url.rstrip('/')}/{path}"
        response = self.requestor.get(full_url, allow_redirects=False)
        
        if response and response.status_code in [200, 301, 302, 403]:
            logger.success(f"Found: {full_url} (Status: {response.status_code})")
            self.found_dirs.append({"url": full_url, "status": response.status_code})

            # Elevate specific sensitive paths to formal vulnerabilities
            sensitive_keywords = ["admin", "config", "backup", "dashboard", "login", "env", "git"]
            if response.status_code == 200 and any(keyword in path.lower() for keyword in sensitive_keywords):
                risk_level = "Medium" if "admin" in path.lower() or "backup" in path.lower() else "Low"
                vuln = {
                    "type": "Information Disclosure",
                    "url": full_url,
                    "severity": risk_level,
                    "risk_name": f"Exposed Sensitive Directory ({path})",
                    "impact": "An attacker can access administrative interfaces, configuration files, or backups, potentially compromising the system.",
                    "evidence": f"HTTP {response.status_code} OK found at sensitive path /{path}",
                    "confidence": "High",
                    "solution": [
                        "Restrict access to administrative and administrative directories using IP whitelisting or robust authentication.",
                        "Remove or block public access to backup files and configuration endpoints."
                    ]
                }
                self.vulnerabilities.append(vuln)
                logger.warn(f"[!] Escalating exposed directory to vulnerability: {full_url}")
