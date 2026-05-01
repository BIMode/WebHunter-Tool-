
import concurrent.futures
from modules.vulns.csrf import CSRFScanner
from modules.vulns.xss import XSSScanner

def test_module_execution():
    print("Initializing modules...")
    csrf = CSRFScanner("http://example.com")
    xss = XSSScanner("http://example.com")
    
    modules = [csrf, xss]
    
    print("Running modules with ThreadPoolExecutor...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        futures = []
        for module in modules:
            # Replicating the call in core/engine.py
            print(f"Submitting {module.__class__.__name__}.run with no args")
            futures.append(executor.submit(module.run))
        
        for future in concurrent.futures.as_completed(futures):
            try:
                result = future.result()
                print(f"Result: {len(result) if result else 0} vulns")
            except Exception as e:
                print(f"CRASH: {e}")

if __name__ == "__main__":
    test_module_execution()
