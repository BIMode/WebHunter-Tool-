import sys
import os

# Add project root to path
sys.path.append(os.path.abspath("C:/Users/manib/OneDrive/Documents/Pentester web/webhunter"))

try:
    from core.utils import logger
    from core.engine import Engine
    from modules.recon.subdomains import SubdomainEnumerator
    from modules.discovery.dir_enum import DirectoryEnumerator
    from modules.vulns.sqli import SQLInjector
    print("Imports successful!")
except Exception as e:
    print(f"Import failed: {e}")
    sys.exit(1)
