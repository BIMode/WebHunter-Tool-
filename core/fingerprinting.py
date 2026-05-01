import re

class Fingerprinter:
    def __init__(self):
        self.signatures = {
            "Apache": {"headers": {"Server": "Apache"}},
            "Nginx": {"headers": {"Server": "nginx"}},
            "IIS": {"headers": {"Server": "IIS"}},
            "PHP": {"headers": {"X-Powered-By": "PHP"}, "cookies": {"PHPSESSID": ""}},
            "ASP.NET": {"headers": {"X-Powered-By": "ASP.NET"}, "cookies": {"ASP.NET_SessionId": ""}},
            "Java": {"cookies": {"JSESSIONID": ""}},
            "Django": {"cookies": {"csrftoken": ""}},
            "Flask": {"cookies": {"session": ""}},
            "WordPress": {"html": "wp-content"},
            "Drupal": {"html": "Drupal"},
            "Joomla": {"html": "Joomla"},
            "jQuery": {"html": "jquery"},
            "Bootstrap": {"html": "bootstrap"},
            "React": {"html": "react"},
            "Vue.js": {"html": "vue"},
            "Angular": {"html": "angular"},
            "MySQL": {"headers": {"Server": "MySQL"}},
            "PostgreSQL": {"headers": {"Server": "PostgreSQL"}},
            "MongoDB": {"html": "MongoDB"},
            "Magento": {"html": "Magento"},
            "Shopify": {"html": "shopify"}
        }

    def fingerprint(self, response):
        """
        Identify technologies used by the target.
        """
        technologies = set()
        
        if not response:
            return list(technologies)

        for tech, sig in self.signatures.items():
            # Check headers
            if "headers" in sig:
                for header, value in sig["headers"].items():
                    if header in response.headers and value.lower() in response.headers[header].lower():
                        technologies.add(tech)

            # Check cookies
            if "cookies" in sig:
                for cookie in sig["cookies"]:
                    if cookie in response.cookies:
                        technologies.add(tech)

            # Check HTML
            if "html" in sig:
                if sig["html"] in response.text:
                    technologies.add(tech)

        return list(technologies)
