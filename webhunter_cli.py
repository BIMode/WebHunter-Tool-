import argparse
import sys
import platform
from colorama import Fore, Style
from core.utils import setup_logging, logger
from core.engine import Engine
from core.chat_interface import ChatInterface
from modules.recon.subdomains import SubdomainEnumerator
from modules.recon.dns_enum import DNSEnumerator
from modules.recon.tech_fingerprint import TechFingerprinter
from modules.recon.waf_detector import WAFDetector
from modules.recon.cloud_enum import CloudEnumerator
from modules.discovery.dir_enum import DirectoryEnumerator
from modules.discovery.param_discovery import ParamDiscoverer
from modules.discovery.js_endpoints import JSEndpointExtractor
from modules.vulns.sqli import SQLInjector
from modules.vulns.xss import XSSScanner
from modules.vulns.ssti import SSTIScanner
from modules.vulns.csrf import CSRFScanner
from modules.vulns.cmdi import CommandInjector
from modules.vulns.headers import HeaderScanner
from modules.vulns.jwt_attack import JWTAttacker
# CEH Advanced Attack Modules — Tier 1 Critical
from modules.vulns.xxe import XXEScanner
from modules.vulns.ssrf import SSRFScanner
from modules.vulns.deserialize import DeserializationScanner
from modules.vulns.ldap import LDAPInjector
from modules.vulns.redirect import RedirectScanner
# CEH Advanced Attack Modules — Tier 2 High
from modules.vulns.clickjack import ClickjackScanner
from modules.vulns.cookie_poison import CookiePoisonScanner
from modules.vulns.hidden_field import HiddenFieldScanner
from modules.vulns.request_smuggling import RequestSmugglingScanner
from modules.vulns.xspa import XSPAScanner
# CEH Advanced Attack Modules — Tier 3 Informational
from modules.vulns.websocket_hijack import WebSocketHijackScanner
from modules.vulns.dos import DoSDetector

def print_banner(exploit_mode=False):
    banner = rf"""
{Fore.RED} __          __  _     _   _             _             _____           
 \ \        / / | |   | | | |           | |           |  __ \          
  \ \  /\  / /__| |__ | |_| |_   _ _ __ | |_ ___ _ __ | |__) | __ ___  
   \ \/  \/ / _ \ '_ \|  _  | | | | '_ \| __/ _ \ '__||  ___/ '__/ _ \ 
    \  /\  /  __/ |_) | | | | |_| | | | | ||  __/ |   | |   | | | (_) |
     \/  \/ \___|_.__/|_| |_|\__,_|_| |_|\__\___|_|   |_|   |_|  \___/ {Style.RESET_ALL}
    """
    
    mode_text = f"{Fore.LIGHTRED_EX}ACTIVE EXPLOITATION! (DANGEROUS){Style.RESET_ALL}" if exploit_mode else "Detection Only"
    
    info = f"""
{Fore.GREEN}WebHunter Pro{Style.RESET_ALL} – Unified Web Penetration Testing Framework
Author        : Open Source Community
Mode          : {mode_text}
OS            : {platform.system()} {platform.release()}
Python        : {platform.python_version()}
Scan Level    : Balanced
{'-'*60}
    """
    print(banner + info)

def main():
    parser = argparse.ArgumentParser(description="WebHunter Pro - Advanced Web Penetration Testing Framework")
    parser.add_argument("-u", "--url", help="Target URL (required for scanning)", required=False)
    parser.add_argument("--level", help="Scan level (1-3)", type=int, default=1)
    parser.add_argument("--threads", help="Number of threads", type=int, default=10)
    parser.add_argument("--subs", help="Enable subdomain enumeration", action="store_true")
    parser.add_argument("--output", help="Output directory", default="reports")
    parser.add_argument("--json", help="Generate JSON report", action="store_true")
    parser.add_argument("--html", help="Generate HTML report", action="store_true")
    parser.add_argument("--csv", help="Generate CSV report", action="store_true")
    parser.add_argument("--proxy", help="Proxy URL (e.g., http://127.0.0.1:8080)")
    parser.add_argument("--rate-limit", help="Rate limit in seconds", type=float, default=0)
    parser.add_argument("--ollama", help="Enable 100 percent free, private local AI analysis using Ollama (requires llama3).", action="store_true")
    parser.add_argument("--exploit", help="DANGER: Enable Active Exploitation mode. WebHunter will actively deploy payloads and extract breached data.", action="store_true")
    parser.add_argument("-q", "--quiet", help="Suppress verbose module scanning console output.", action="store_true")
    parser.add_argument("--chat", help="Path to a generated JSON report to launch an interactive AI chat.", default=None)
    
    args = parser.parse_args()
    
    print_banner(exploit_mode=args.exploit)
    
    setup_logging()
    
    if args.quiet:
        logger.quiet_mode = True
        
    if args.chat:
        chat_ui = ChatInterface(report_path=args.chat, use_ollama=args.ollama)
        chat_ui.start()
        return

    # If --chat is NOT passed, ensure url is required
    if not args.url:
        parser.error("The -u/--url argument is required for scanning unless --chat is used.")
        
    options = {
        "url": args.url,
        "level": args.level,
        "threads": args.threads,
        "subs": args.subs,
        "output": args.output,
        "json": args.json,
        "html": args.html,
        "csv": args.csv,
        "proxy": args.proxy,
        "rate_limit": args.rate_limit,
        "use_ollama": args.ollama,
        "exploit_mode": args.exploit
    }
    
    engine = Engine(options)
    
    # Register modules
    # Vulnerability Modules (registered to self.modules)
    engine.register_module(SQLInjector(args.url))
    engine.register_module(XSSScanner(args.url))
    engine.register_module(SSTIScanner(args.url))
    engine.register_module(CSRFScanner(args.url))
    engine.register_module(CommandInjector(args.url))
    engine.register_module(HeaderScanner(args.url))
    engine.register_module(JWTAttacker(args.url))
    # CEH Tier 1 — Critical
    engine.register_module(XXEScanner(args.url))
    engine.register_module(SSRFScanner(args.url))
    engine.register_module(DeserializationScanner(args.url))
    engine.register_module(LDAPInjector(args.url))
    engine.register_module(RedirectScanner(args.url))
    # CEH Tier 2 — High Priority
    engine.register_module(ClickjackScanner(args.url))
    engine.register_module(CookiePoisonScanner(args.url))
    engine.register_module(HiddenFieldScanner(args.url))
    engine.register_module(RequestSmugglingScanner(args.url))
    engine.register_module(XSPAScanner(args.url))
    # CEH Tier 3 — Informational
    engine.register_module(WebSocketHijackScanner(args.url))
    engine.register_module(DoSDetector(args.url))
    
    # Recon Modules
    # Extract domain for SubdomainEnumerator
    from urllib.parse import urlparse
    domain = urlparse(args.url).netloc
    engine.register_recon_module(SubdomainEnumerator(domain))
    engine.register_recon_module(DNSEnumerator(domain))
    engine.register_recon_module(TechFingerprinter(args.url))
    engine.register_recon_module(WAFDetector(args.url))
    engine.register_recon_module(CloudEnumerator(args.url))
    
    # Discovery Modules
    engine.register_discovery_module(DirectoryEnumerator(args.url))
    engine.register_discovery_module(ParamDiscoverer(args.url))
    engine.register_discovery_module(JSEndpointExtractor(args.url))
    
    engine.start()

if __name__ == "__main__":
    main()
