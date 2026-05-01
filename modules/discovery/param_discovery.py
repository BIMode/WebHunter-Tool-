from core.requestor import Requestor
from core.utils import logger
from core.context_analyzer import ContextAnalyzer

class ParamDiscoverer:
    def __init__(self, url):
        self.url = url
        self.requestor = Requestor()
        self.analyzer = ContextAnalyzer()
        self.params = ["id", "user", "page", "dir", "search", "q", "view", "file", "cmd", "exec"]
        self.found_params = []

    def run(self):
        logger.info(f"Starting parameter discovery for {self.url}")
        
        base_response = self.requestor.get(self.url)
        if not base_response:
            return []

        for param in self.params:
            # Test GET parameter
            response = self.requestor.get(self.url, params={param: "test_value"})
            if self.analyzer.is_different(base_response, response):
                logger.success(f"Found parameter: {param} (GET)")
                self.found_params.append({"param": param, "method": "GET"})

            # Test POST parameter
            response = self.requestor.post(self.url, data={param: "test_value"})
            if self.analyzer.is_different(base_response, response):
                logger.success(f"Found parameter: {param} (POST)")
                self.found_params.append({"param": param, "method": "POST"})

        return self.found_params
