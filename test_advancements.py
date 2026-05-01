import sys
import os

# Add parent directory to path to import core modules
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.engine import Engine
from core.ai_analyst import AIAnalyst
from core.reporting import Reporter

def test_mock_report():
    print("[*] Starting Mock Test for WebHunter Pro Advancements...")
    
    # Simulate some findings
    options = {"url": "http://mock-target.com", "output": "test_reports", "html": True}
    engine = Engine(options)
    
    # Mock some reconnaissance results
    engine.results["technologies"] = ["MySQL", "Apache", "PHP"]
    
    # Mock some vulnerability findings
    engine.results["vulnerabilities"] = [
        {
            "type": "SQL Injection",
            "severity": "Critical",
            "risk_name": "Error-Based SQLi",
            "url": "http://mock-target.com/index.php?id=1'",
            "impact": "Full database access.",
            "evidence": "MySQL Error 1064",
            "solution": ["Use prepared statements."]
        },
        {
            "type": "Security Header Missing",
            "severity": "Low",
            "risk_name": "X-Frame-Options Missing",
            "url": "http://mock-target.com/",
            "impact": "Clickjacking vulnerability.",
            "evidence": "Header not found",
            "solution": ["Add X-Frame-Options: DENY"]
        }
    ]
    
    # Run AI Analysis
    print("[*] Running AI Strategic Analysis...")
    analyst = AIAnalyst()
    engine.results["ai_insights"] = analyst.analyze(engine.results)
    
    # Generate the report
    print("[*] Generating HTML Report...")
    reporter = Reporter(output_dir="test_reports", target="http://mock-target.com")
    out_path = reporter.generate_html(engine.results)
    
    print(f"\n[+] SUCCESS! Test report generated at: {out_path}")
    print("[+] Open this file in your browser to see the 'AI Security Strategic Analysis' section.")

if __name__ == "__main__":
    test_mock_report()
