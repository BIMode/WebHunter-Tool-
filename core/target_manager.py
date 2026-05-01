import tldextract
from urllib.parse import urlparse
from core.utils import logger

class TargetManager:
    def __init__(self):
        self.targets = set()
        self.subdomains = set()
        self.urls = set()
        self.scope_domains = set()

    def add_target(self, target):
        """
        Add a target (URL or domain) to the scope.
        """
        if not target:
            return

        if not target.startswith("http://") and not target.startswith("https://"):
            target = "http://" + target

        if target in self.targets:
            return

        parsed = urlparse(target)
        domain = parsed.netloc
        
        if not domain:
            return

        self.targets.add(target)
        self.scope_domains.add(self.get_root_domain(domain))
        logger.info(f"Added target: {target}")

    def add_subdomain(self, subdomain):
        """
        Add a discovered subdomain.
        """
        if subdomain in self.subdomains:
            return
        
        root_domain = self.get_root_domain(subdomain)
        if root_domain in self.scope_domains:
            self.subdomains.add(subdomain)
            # logger.debug(f"Added subdomain: {subdomain}")

    def add_url(self, url):
        """
        Add a discovered URL.
        """
        if url in self.urls:
            return
            
        parsed = urlparse(url)
        root_domain = self.get_root_domain(parsed.netloc)
        
        if root_domain in self.scope_domains:
            self.urls.add(url)
            # logger.debug(f"Added URL: {url}")

    def get_root_domain(self, domain):
        """
        Extract the root domain from a subdomain/domain.
        """
        extracted = tldextract.extract(domain)
        return f"{extracted.domain}.{extracted.suffix}"

    def get_subdomains(self):
        return list(self.subdomains)

    def get_urls(self):
        return list(self.urls)
