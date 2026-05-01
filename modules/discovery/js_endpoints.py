import re
from core.requestor import Requestor
from core.utils import logger

class JSEndpointExtractor:
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        self.endpoints = set()

    def run(self):
        logger.info(f"Extracting JS endpoints from {self.url}")
        response = self.requestor.get(self.url)
        if not response:
            return []

        # Find JS files
        js_files = re.findall(r'src=["\'](.*?\.js)["\']', response.text)
        for js_file in js_files:
            if not js_file.startswith("http"):
                js_file = f"{self.url.rstrip('/')}/{js_file.lstrip('/')}"
            
            self.analyze_js(js_file)

        return list(self.endpoints)

    def analyze_js(self, js_url):
        logger.debug(f"Analyzing JS file: {js_url}")
        response = self.requestor.get(js_url)
        if response:
            # Regex for endpoints (simplified LinkFinder regex)
            regex = r"""
              (?:"|')                               # Start newline delimiter
              (
                ((?:[a-zA-Z]{1,10}://|//)           # Match a scheme [a-Z]*1-10 or //
                [^"'/]{1,}\.                        # Match a domainname (any character + dot)
                [a-zA-Z]{2,}[^"']{0,})              # The domainextension and/or path
                |
                ((?:/|\.\./|\./)                    # Start with /,../,./
                [^"'><,;| *()(%%$^/\\\[\]]          # Next character can't be...
                [^"'><,;|()]{1,})                   # Rest of the characters can't be
                |
                ([a-zA-Z0-9_\-/]{1,}/               # Relative endpoint with /
                [a-zA-Z0-9_\-/]{1,})                # Rest of the endpoint
              )
              (?:"|')                               # End newline delimiter
            """
            matches = re.finditer(regex, response.text, re.VERBOSE)
            for match in matches:
                endpoint = match.group(1)
                if endpoint:
                    self.endpoints.add(endpoint)
                    logger.success(f"Found endpoint in JS: {endpoint}")
