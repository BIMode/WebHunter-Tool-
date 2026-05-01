from core.fingerprinting import Fingerprinter
from core.requestor import Requestor
from core.utils import logger

class TechFingerprinter:
    def __init__(self, url):
        self.url = url
        self.fingerprinter = Fingerprinter()
        self.requestor = Requestor()

    def run(self):
        logger.info(f"Fingerprinting technologies for {self.url}")
        response = self.requestor.get(self.url)
        if response:
            technologies = self.fingerprinter.fingerprint(response)
            if technologies:
                logger.success(f"Detected technologies: {', '.join(technologies)}")
            return technologies
        return []
