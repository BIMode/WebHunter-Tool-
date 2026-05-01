import dns.resolver
from core.utils import logger

class DNSEnumerator:
    def __init__(self, domain):
        self.domain = domain
        self.records = {}

    def run(self):
        logger.info(f"Starting DNS enumeration for {self.domain}")
        record_types = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT']
        
        for record_type in record_types:
            try:
                answers = dns.resolver.resolve(self.domain, record_type)
                self.records[record_type] = [r.to_text() for r in answers]
                logger.info(f"Found {len(answers)} {record_type} records")
            except dns.resolver.NoAnswer:
                pass
            except dns.resolver.NXDOMAIN:
                logger.debug(f"Domain {self.domain} does not exist")
                break
            except Exception as e:
                logger.debug(f"DNS lookup failed for {record_type}: {e}")

        return self.records
