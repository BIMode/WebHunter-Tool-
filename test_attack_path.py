import sys
import os

sys.path.append(os.path.join(os.path.dirname(__file__), 'core'))
from reporting import Reporter

mock_data = {
    "target": "http://victim.test",
    "vulnerabilities": [
        {
            "type": "Information Disclosure",
            "url": "http://victim.test/backup",
            "severity": "Medium",
            "risk_name": "Exposed Sensitive Directory (/backup)",
            "impact": "Exposed files",
            "evidence": "HTTP 200 OK",
            "confidence": "High",
            "solution": ["Restrict access"]
        },
        {
            "type": "Command Injection",
            "url": "http://victim.test/ping?ip=127.0.0.1;id",
            "severity": "Critical",
            "risk_name": "Command Injection (CMDi)",
            "impact": "Full server compromise.",
            "evidence": "Output containing user data",
            "confidence": "High",
            "solution": ["Sanitize input"]
        }
    ],
    "ai_insights": []
}

reporter = Reporter(output_dir="test_reports")
html_path = reporter.generate_html(mock_data)
print(f"Generated test attack path report at: {html_path}")
