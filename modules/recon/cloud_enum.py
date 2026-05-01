import concurrent.futures
from urllib.parse import urlparse
from core.requestor import Requestor
from core.utils import logger

class CloudEnumerator:
    def __init__(self, url):
        self.url = url
        self.domain = self._extract_domain(url)
        self.requestor = Requestor()
        
        # We derive the "company name" from the domain (e.g. target.com -> target)
        self.base_name = self.domain.split('.')[0] if '.' in self.domain else self.domain
        
        # Common permutations for cloud storage naming
        self.permutations = [
            "", "-dev", "-prod", "-staging", "-test", "-assets", 
            "-backup", "-public", "-private", "-static", "-media", 
            "dev-", "prod-", "staging-"
        ]
        
    def _extract_domain(self, target_url):
        try:
            parsed = urlparse(target_url)
            domain = parsed.netloc
            if domain.startswith("www."):
                domain = domain[4:]
            if ":" in domain:
                domain = domain.split(":")[0]
            return domain
        except:
            return target_url.replace("http://", "").replace("https://", "").split("/")[0]

    def _check_s3(self, bucket_name):
        url = f"https://{bucket_name}.s3.amazonaws.com"
        try:
            # We don't want redirects, we want to see the XML response of the bucket
            response = self.requestor.get(url, allow_redirects=False)
            if response:
                if response.status_code == 200 and "ListBucketResult" in response.text:
                    logger.success(f"[+++] CLOUD LEAK: Open AWS S3 Bucket found: {url}")
                    return {
                        "type": "Cloud Misconfiguration",
                        "url": url,
                        "description": "Publicly accessible AWS S3 Bucket containing potentially sensitive files."
                    }
                elif response.status_code == 403:
                    # Bucket exists but is protected
                    logger.info(f"    [Cloud] Protected S3 Bucket found: {url}")
        except:
            pass
        return None

    def _check_firebase(self, db_name):
        url = f"https://{db_name}.firebaseio.com/.json"
        try:
            response = self.requestor.get(url, allow_redirects=False)
            if response:
                if response.status_code == 200 and response.text != "null":
                    logger.success(f"[+++] CLOUD LEAK: Open Firebase Database found: {url}")
                    return {
                        "type": "Cloud Misconfiguration",
                        "url": url,
                        "description": "Publicly accessible Firebase Database allowing unauthenticated data reads."
                    }
        except:
            pass
        return None

    def _check_azure_blob(self, storage_name):
        url = f"https://{storage_name}.blob.core.windows.net/?comp=list"
        try:
            response = self.requestor.get(url, allow_redirects=False)
            if response:
                # 400 Bad request on the root often implies the account exists
                # Real checking requires appending a container name, but this is a solid recon heuristic
                if response.status_code in [200, 400]:
                    logger.info(f"    [Cloud] Potential Azure Storage Account found: {storage_name}")
        except:
            pass
        return None

    def run(self):
        logger.info(f"Commencing Cloud Infrastructure Reconnaissance for '{self.base_name}'...")
        results = []
        
        # Generate permutations
        names_to_test = [f"{self.base_name}{perm}" for perm in self.permutations]
        
        logger.info(f"    Testing {len(names_to_test)} permutations across AWS, Azure, and Firebase...")
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            s3_futures = [executor.submit(self._check_s3, name) for name in names_to_test]
            firebase_futures = [executor.submit(self._check_firebase, name) for name in names_to_test]
            azure_futures = [executor.submit(self._check_azure_blob, name) for name in names_to_test]
            
            for future in concurrent.futures.as_completed(s3_futures + firebase_futures + azure_futures):
                result = future.result()
                if result:
                    results.append(result)
                    
        return results
