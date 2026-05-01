import logging
import sys
import platform
import colorama
from colorama import Fore, Style, Back

# Initialize colorama
colorama.init(autoreset=True)

class Logger:
    def __init__(self, level=logging.INFO):
        self.logger = logging.getLogger("WebHunter")
        self.logger.setLevel(level)
        self.logger.propagate = False
        self.quiet_mode = False
        # Guard against adding duplicate handlers (called at import AND in setup_logging)
        if not self.logger.handlers:
            handler = logging.StreamHandler(sys.stdout)
            formatter = logging.Formatter('%(message)s')
            handler.setFormatter(formatter)
            self.logger.addHandler(handler)

    def info(self, message):
        if not self.quiet_mode:
            self.logger.info(f"{Fore.BLUE}[*]{Style.RESET_ALL} {message}")

    def success(self, message):
        self.logger.info(f"{Fore.GREEN}[+]{Style.RESET_ALL} {message}")

    def warning(self, message):
        self.logger.info(f"{Fore.YELLOW}[!]{Style.RESET_ALL} {message}")

    # Alias used in some modules
    def warn(self, message):
        self.warning(message)

    def error(self, message):
        self.logger.info(f"{Fore.RED}[-]{Style.RESET_ALL} {message}")

    def debug(self, message):
        self.logger.debug(f"{Fore.CYAN}[DEBUG]{Style.RESET_ALL} {message}")

    def log_risk(self, vuln_type, target, risk_level, impact, evidence, confidence, solution):
        """
        Log a vulnerability with risk-aware formatting.
        """
        color = Fore.WHITE
        if risk_level.upper() == "CRITICAL":
            color = Fore.RED + Style.BRIGHT
        elif risk_level.upper() == "HIGH":
            color = Fore.RED
        elif risk_level.upper() == "MEDIUM":
            color = Fore.YELLOW
        elif risk_level.upper() == "LOW":
            color = Fore.BLUE
        elif risk_level.upper() == "INFO":
            color = Fore.GREEN

        self.logger.info(f"\n{color}[{risk_level.upper()}] {vuln_type}{Style.RESET_ALL}")
        self.logger.info(f"Target      : {target}")
        self.logger.info(f"Risk Level  : {color}{risk_level}{Style.RESET_ALL}")
        self.logger.info(f"Impact      : {impact}")
        self.logger.info(f"Evidence    : {evidence}")
        self.logger.info(f"Confidence  : {confidence}")
        self.logger.info(f"{Fore.CYAN}Solution:{Style.RESET_ALL}")
        for line in solution:
            self.logger.info(f"- {line}")
        self.logger.info("-" * 50)

# Global logger instance
logger = Logger()

def setup_logging(level=logging.INFO):
    # Just update the log level — do NOT create a new Logger() to avoid duplicate handlers
    logging.getLogger("WebHunter").setLevel(level)


def print_banner():
    banner = rf"""
{Fore.RED} __          __  _     _   _             _             _____           
 \ \        / / | |   | | | |           | |           |  __ \          
  \ \  /\  / /__| |__ | |_| |_   _ _ __ | |_ ___ _ __ | |__) | __ ___  
   \ \/  \/ / _ \ '_ \|  _  | | | | '_ \| __/ _ \ '__||  ___/ '__/ _ \ 
    \  /\  /  __/ |_) | | | | |_| | | | | ||  __/ |   | |   | | | (_) |
     \/  \/ \___|_.__/|_| |_|\__,_|_| |_|\__\___|_|   |_|   |_|  \___/ {Style.RESET_ALL}
    """
    print(banner)
    print(f"{Fore.CYAN}WebHunter Pro – Unified Web Penetration Testing Framework{Style.RESET_ALL}")
    print(f"Author        : Open Source Community")
    print(f"Mode          : {Fore.YELLOW}Detection Only{Style.RESET_ALL}")
    print(f"OS            : {platform.system()} {platform.release()}")
    print(f"Python        : {sys.version.split()[0]}")
    print(f"Scan Level    : Balanced")
    print("-" * 60)

