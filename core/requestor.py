import requests
import time
import random
import urllib3
from fake_useragent import UserAgent
from core.utils import logger

# Globally disable the urllib3 InsecureRequestWarning when verifying is False
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class Requestor:
    def __init__(self, rate_limit=0, timeout=10, proxy=None):
        self.session = requests.Session()
        self.rate_limit = rate_limit
        self.timeout = timeout
        self.ua = UserAgent()
        self.proxy = proxy
        
        if self.proxy:
            self.session.proxies = {
                "http": self.proxy,
                "https": self.proxy
            }

    def _get_headers(self):
        return {
            "User-Agent": self.ua.random,
            "Accept": "*/*",
            "Connection": "keep-alive"
        }

    def get(self, url, params=None, headers=None, allow_redirects=True):
        try:
            if self.rate_limit > 0:
                time.sleep(self.rate_limit)
            
            req_headers = self._get_headers()
            if headers:
                req_headers.update(headers)

            response = self.session.get(
                url,
                params=params,
                headers=req_headers,
                timeout=self.timeout,
                allow_redirects=allow_redirects,
                verify=False
            )
            return response
        except requests.RequestException as e:
            logger.debug(f"Request failed: {e}")
            return None

    def post(self, url, data=None, json=None, headers=None, allow_redirects=True):
        try:
            if self.rate_limit > 0:
                time.sleep(self.rate_limit)

            req_headers = self._get_headers()
            if headers:
                req_headers.update(headers)

            response = self.session.post(
                url,
                data=data,
                json=json,
                headers=req_headers,
                timeout=self.timeout,
                allow_redirects=allow_redirects,
                verify=False
            )
            return response
        except requests.RequestException as e:
            logger.debug(f"Request failed: {e}")
            return None
