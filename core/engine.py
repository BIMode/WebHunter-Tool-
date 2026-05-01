import concurrent.futures
import time
import os
from urllib.parse import urlparse
from core.target_manager import TargetManager
from core.requestor import Requestor
from core.reporting import Reporter
from core.utils import logger
from core.ai_analyst import AIAnalyst

# Resolve the absolute base directory of the project (where webhunter_cli.py lives)
_BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

class Engine:
    def __init__(self, options):
        self.options = options
        self.target_manager = TargetManager()
        self.requestor = Requestor(
            rate_limit=options.get("rate_limit", 0),
            timeout=options.get("timeout", 10),
            proxy=options.get("proxy")
        )
        # Always resolve output dir as absolute path so reports save correctly
        # regardless of what directory the user runs the command from
        raw_output = options.get("output", "reports")
        if not os.path.isabs(raw_output):
            raw_output = os.path.join(_BASE_DIR, raw_output)
        self.reporter = Reporter(output_dir=raw_output, target=options.get("url"))
        self.results = {
            "target": options.get("url"), 
            "vulnerabilities": [], 
            "technologies": [],
            "start_time": time.time()
        }
        self.modules = []
        self.ai_analyst = AIAnalyst(use_ollama=options.get("use_ollama", False))
        self.waf_detected = False

    def register_module(self, module):
        self.modules.append(module)

    def register_recon_module(self, module):
        if not hasattr(self, 'recon_modules'):
            self.recon_modules = []
        self.recon_modules.append(module)

    def register_discovery_module(self, module):
        if not hasattr(self, 'discovery_modules'):
            self.discovery_modules = []
        self.discovery_modules.append(module)

    def start(self):
        logger.info(f"[*] Initializing WebHunter Pro for: {self.results['target']}")
        
        # Add initial target
        self.target_manager.add_target(self.options.get("url"))
        
        try:
            # Run Recon Modules
            if self.options.get("subs"):
                self.run_recon()

            # Run Discovery Modules
            self.run_discovery()

            # Run Vulnerability Modules
            self.run_vulns()

            # AI Analysis
            logger.info("[*] Performing AI Security Strategic Analysis...")
            self.results["ai_insights"] = self.ai_analyst.analyze(self.results)
            
        except KeyboardInterrupt:
            logger.warn("\n[!] Scan aborted by user (Ctrl+Cor SIGINT). Saving partial results...")
            
        finally:
            self.results["end_time"] = time.time()
            # Generate Reports regardless of whether it finished naturally or was aborted
            self.generate_reports()

    def run_recon(self):
        if hasattr(self, 'recon_modules') and self.recon_modules:
            logger.info("[*] Running Reconnaissance Phase...")
            for module in self.recon_modules:
                try:
                    results = module.run()
                    if results:
                        if "recon" not in self.results:
                            self.results["recon"] = []
                        self.results["recon"].extend(results)
                        # Capture technologies
                        if "TechFingerprinter" in str(type(module)):
                            self.results["technologies"] = results
                        # Flag WAF detection globally
                        if "WAFDetector" in str(type(module)):
                            self.waf_detected = True
                        # Elevate Cloud Leaks to Vulnerabilities list
                        if "CloudEnumerator" in str(type(module)):
                            for finding in results:
                                if isinstance(finding, dict) and finding.get("type") == "Cloud Misconfiguration":
                                    logger.warn(f"[!] REAL-TIME FINDING: HIGH - {finding.get('type')} on {finding.get('url')}")
                                    
                                    # Format it for the HTML Reporter
                                    vuln_dict = {
                                        "type": finding.get("type"),
                                        "url": finding.get("url"),
                                        "severity": "High",
                                        "risk_name": "Exposed Cloud Internal Infrastructure",
                                        "impact": finding.get("description"),
                                        "evidence": f"Unauthenticated access permitted at {finding.get('url')}",
                                        "confidence": "High",
                                        "solution": [
                                            "Implement strict access control policies on the cloud storage container.",
                                            "Ensure 'Block Public Access' is enabled on AWS S3.",
                                            "Require authentication for all Firebase database reads."
                                        ]
                                    }
                                    self.results["vulnerabilities"].append(vuln_dict)
                except Exception as e:
                    logger.error(f"Recon module failed: {e}")

    def run_discovery(self):
        if hasattr(self, 'discovery_modules') and self.discovery_modules:
            logger.info("[*] Running Discovery Phase...")
            for module in self.discovery_modules:
                try:
                    results = module.run()
                    if results:
                        if "discovery" not in self.results:
                            self.results["discovery"] = []
                            
                        # Handle new structured dictionary returns (e.g. dir_enum.py)
                        if isinstance(results, dict):
                            if "discovery" in results:
                                self.results["discovery"].extend(results["discovery"])
                            if "vulnerabilities" in results and results["vulnerabilities"]:
                                for vuln in results["vulnerabilities"]:
                                    sev = vuln.get("severity", "Info").upper()
                                    logger.warn(f"[!] REAL-TIME FINDING: {sev} - {vuln.get('type')} on {vuln.get('url')}")
                                self.results["vulnerabilities"].extend(results["vulnerabilities"])
                        # Handle legacy raw list returns
                        elif isinstance(results, list):
                            self.results["discovery"].extend(results)
                except Exception as e:
                    logger.error(f"Discovery module failed: {e}")

    def run_vulns(self):
        logger.info("[*] Running Vulnerability Analysis Phase (Real-time finding enabled)...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.options.get("threads", 10)) as executor:
            # Map future → module name so we can report which module crashed
            future_to_module = {}
            for module in self.modules:
                # Inject exploit authorization into the child module 
                module.exploit_mode = getattr(self, "exploit_mode", False)
                # Inject WAF intelligence into the child module
                module.waf_detected = self.waf_detected
                
                if hasattr(module, 'set_technologies'):
                    module.set_technologies(self.results.get("technologies", []))
                future = executor.submit(module.run)
                future_to_module[future] = type(module).__name__

            for future in concurrent.futures.as_completed(future_to_module):
                module_name = future_to_module[future]
                try:
                    results = future.result()
                    if results:
                        # REAL-TIME LOGGING: Log findings as they come in
                        for vuln in results:
                            sev = vuln.get("severity", "Info").upper()
                            logger.warn(f"[!] REAL-TIME FINDING: {sev} - {vuln.get('type')} on {vuln.get('url')}")
                        self.results["vulnerabilities"].extend(results)
                except Exception as e:
                    import traceback
                    logger.error(f"Module '{module_name}' crashed: {e}")
                    logger.debug(traceback.format_exc())


    def generate_reports(self):
        logger.info("Saving results to separated reports...")
        # Always generate HTML report by default so findings are never lost
        self.reporter.generate_html(self.results)
        if self.options.get("json"):
            self.reporter.generate_json(self.results)
        if self.options.get("csv"):
            self.reporter.generate_csv(self.results)
