import json
import csv
import os
from datetime import datetime
from urllib.parse import urlparse
from core.utils import logger

class Reporter:
    # Project root = parent of the 'core' folder where this file lives
    _PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

    def __init__(self, output_dir="reports", target=None):
        self.target = target

        # Generate a unique base name: drngpasc_20260225_061900
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        domain = "scan"
        if target:
            parsed = urlparse(target)
            parts = parsed.netloc.split('.')
            if len(parts) > 1:
                # www.drngpasc.ac.in → drngpasc | drngpasc.com → drngpasc
                domain = parts[1] if parts[0] == 'www' else parts[0]
            elif len(parts) == 1 and parts[0]:
                domain = parts[0]

        self.base_filename = f"{domain}_{timestamp}"

        # Always make output_dir absolute so reports land in the right place
        # regardless of what directory the user runs the command from
        if not os.path.isabs(output_dir):
            output_dir = os.path.join(self._PROJECT_ROOT, output_dir)
            
        self.output_dir = os.path.join(output_dir, self.base_filename)

        try:
            if not os.path.exists(self.output_dir):
                os.makedirs(self.output_dir)
        except Exception as e:
            logger.error(f"Failed to create report directory {self.output_dir}: {e}")


    def _calculate_summary(self, data):
        vulns = data.get("vulnerabilities", [])
        summary = {
            "total": len(vulns),
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
            "top_critical": []
        }
        
        for v in vulns:
            severity = v.get("severity", "info").lower()
            if severity in summary:
                summary[severity] += 1
            if severity == "critical":
                summary["top_critical"].append(v.get("type"))

        summary["top_critical"] = list(set(summary["top_critical"]))[:3]
        
        if summary["critical"] > 0 or summary["high"] > 2:
            summary["posture"] = "Poor"
        elif summary["high"] > 0 or summary["medium"] > 5:
            summary["posture"] = "Moderate"
        elif summary["medium"] > 0 or summary["low"] > 5:
            summary["posture"] = "Good"
        else:
            summary["posture"] = "Excellent"
            
        return summary

    def _generate_attack_path(self, vulns):
        # Heuristic engine to chain vulnerabilities into an Attack Map
        types = [v.get("type") for v in vulns]
        
        has_disclosure = "Information Disclosure" in types
        has_xss = "Cross-Site Scripting" in types
        has_sqli = "SQL Injection" in types
        has_cmdi = "Command Injection" in types
        has_xxe = "XML External Entity" in types
        has_ssrf = "Server-Side Request Forgery" in types
        has_deserialization = "Insecure Deserialization" in types
        has_upload = "Unrestricted File Upload" in types
        
        graph = "graph TD\n"
        graph += "    Attacker((Attacker)):::attacker\n"
        graph += "    classDef attacker fill:#f85149,stroke:#fff,stroke-width:2px,color:#fff;\n"
        graph += "    classDef step fill:#161b22,stroke:#58a6ff,stroke-width:2px,color:#c9d1d9;\n"
        graph += "    classDef critical fill:#f85149,stroke:#fff,stroke-width:2px,color:#fff;\n"
        
        paths_generated = 0
        
        if has_disclosure and (has_sqli or has_cmdi):
            graph += "    Attacker -->|Discovers hidden panel| InfoDisclosure[\"Information Disclosure\"]:::step\n"
            if has_sqli:
                graph += "    InfoDisclosure -->|Finds unprotected DB field| SQLi[\"SQL Injection (Data Exfiltration)\"]:::critical\n"
            if has_cmdi:
                graph += "    InfoDisclosure -->|Finds unprotected system exec| CMDi[\"Command Injection (RCE Takeover)\"]:::critical\n"
            paths_generated += 1
            
        if has_ssrf and has_cmdi:
            graph += "    Attacker -->|Bypasses perimeter| SSRF[\"Server-Side Request Forgery\"]:::step\n"
            graph += "    SSRF -->|Pivots to internal infra| CMDi2[\"Internal Command Injection\"]:::critical\n"
            paths_generated += 1
            
        if has_xxe and has_ssrf:
            graph += "    Attacker -->|Uploads malicious XML| XXE[\"XML External Entity\"]:::step\n"
            graph += "    XXE -->|Forces internal port scan| SSRF2[\"SSRF via XXE\"]:::step\n"
            paths_generated += 1

        if has_xss:
            graph += "    Attacker -->|Sends malicious link| XSS[\"Cross-Site Scripting\"]:::step\n"
            graph += "    XSS -->|Steals Admin Cookie| SessionHijack[\"Admin Session Hijacked\"]:::critical\n"
            paths_generated += 1
            
        if paths_generated == 0 and len(vulns) > 0:
            # Fallback path if no advanced chains match
            highest_sev_vuln = sorted(vulns, key=lambda x: {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}.get(x.get("severity", "Info"), 0), reverse=True)[0]
            # Safely replace any internal quotes to prevent string closure conflicts
            safe_type = str(highest_sev_vuln.get('type', 'Unknown')).replace('"', "'")
            graph += f"    Attacker -->|Exploits Vector| V1[\"{safe_type}\"]:::step\n"
            if highest_sev_vuln.get("severity", "") in ["Critical", "High"]:
                graph += "    V1 -->|Compromise| System[\"System Compromised\"]:::critical\n"
            paths_generated += 1
            
        return graph if paths_generated > 0 else None

    def generate_json(self, data):
        data["executive_summary"] = self._calculate_summary(data)
        filename = f"{self.base_filename}.json"
        filepath = os.path.join(self.output_dir, filename)
        try:
            with open(filepath, "w") as f:
                json.dump(data, f, indent=4)
            logger.success(f"JSON report generated: {filepath}")
            return filepath
        except Exception as e:
            logger.error(f"Failed to generate JSON report: {e}")
            return None

    def generate_csv(self, data):
        filename = f"{self.base_filename}.csv"
        filepath = os.path.join(self.output_dir, filename)
        try:
            with open(filepath, "w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(["Vulnerability", "URL", "Severity", "Risk Name", "Impact", "Solution", "Confidence"])
                for item in data.get("vulnerabilities", []):
                    writer.writerow([
                        item.get("type"),
                        item.get("url"),
                        item.get("severity"),
                        item.get("risk_name", ""),
                        item.get("impact", ""),
                        "; ".join(item.get("solution", [])),
                        item.get("confidence", "")
                    ])
            logger.success(f"CSV report generated: {filepath}")
            return filepath
        except Exception as e:
            logger.error(f"Failed to generate CSV report: {e}")
            return None

    def generate_html(self, data):
        summary = self._calculate_summary(data)
        vulns = data.get("vulnerabilities", [])
        attack_graph = self._generate_attack_path(vulns)
        
        filename = f"{self.base_filename}.html"
        filepath = os.path.join(self.output_dir, filename)
        
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>WebHunter Pro: {data.get("target")}</title>
            <script src="https://cdn.jsdelivr.net/npm/mermaid/dist/mermaid.min.js"></script>
            <script>mermaid.initialize({{startOnLoad:true, theme: 'default'}});</script>
            <style>
                body {{ font-family: 'Inter', system-ui, -apple-system, sans-serif; margin: 0; padding: 20px; background-color: #f6f8fa; color: #24292f; }}
                h1, h2, h3 {{ color: #0969da; }}
                .container {{ max-width: 1000px; margin: 0 auto; background: #ffffff; padding: 30px; border-radius: 12px; box-shadow: 0 8px 24px rgba(0,0,0,0.1); border: 1px solid #d0d7de; }}
                .summary-box {{ display: flex; justify-content: space-around; margin-bottom: 30px; padding: 20px; background: #f6f8fa; border-radius: 10px; border: 1px solid #d0d7de; }}
                .stat {{ text-align: center; }}
                .stat-number {{ font-size: 28px; font-weight: 800; color: #24292f; }}
                .vuln {{ border: 1px solid #d0d7de; padding: 20px; margin-bottom: 20px; border-radius: 8px; background: #ffffff; transition: transform 0.2s; }}
                .vuln:hover {{ transform: translateY(-2px); border-color: #0969da; }}
                .critical {{ border-left: 6px solid #cf222e; }}
                .high {{ border-left: 6px solid #b05c0f; }}
                .medium {{ border-left: 6px solid #9a6700; }}
                .low {{ border-left: 6px solid #0969da; }}
                .badge {{ padding: 4px 12px; border-radius: 20px; color: white; font-weight: bold; font-size: 13px; text-transform: uppercase; }}
                .badge-critical {{ background-color: #cf222e; }}
                .badge-high {{ background-color: #b05c0f; }}
                .badge-medium {{ background-color: #9a6700; color: #ffffff; }}
                .badge-low {{ background-color: #0969da; }}
                details {{ margin-top: 15px; background: #f6f8fa; padding: 12px; border-radius: 6px; border: 1px solid #d0d7de; }}
                summary {{ cursor: pointer; font-weight: 600; color: #0969da; }}
                pre {{ background: #f6f8fa; padding: 15px; border-radius: 6px; border: 1px solid #d0d7de; color: #0969da; overflow-x: auto; }}
                .ai-box {{ background: #ffffff; border: 1px solid #0969da; padding: 25px; border-radius: 10px; margin-bottom: 40px; border-left: 12px solid #0969da; position: relative; overflow: hidden; box-shadow: 0 4px 12px rgba(9,105,218,0.1); }}
                .ai-box::after {{ content: "AI INSIGHT"; position: absolute; top: 10px; right: -25px; background: #0969da; color: #ffffff; padding: 5px 40px; transform: rotate(45deg); font-weight: 900; font-size: 10px; }}
                .attack-map {{ background: #ffffff; border: 1px solid #d0d7de; padding: 20px; border-radius: 10px; margin-bottom: 40px; text-align: center; box-shadow: 0 4px 12px rgba(0,0,0,0.05); }}
                .insight-item {{ margin-bottom: 25px; border-bottom: 1px solid #d0d7de; padding-bottom: 15px; }}
                .insight-title {{ font-size: 1.25em; font-weight: bold; color: #0969da; }}
                .insight-observation {{ margin: 10px 0; color: #57606a; line-height: 1.6; font-style: italic; }}
                .insight-action {{ color: #1a7f37; background: rgba(45, 164, 78, 0.1); padding: 10px 15px; border-radius: 6px; border: 1px solid rgba(45, 164, 78, 0.2); margin-top: 10px; display: block; }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1 style="margin-top:0;">🛡️ WebHunter Pro Report</h1>
                <p><strong>Target Audit:</strong> <span style="color: #79c0ff">{data.get("target")}</span></p>
                <p><strong>Scan Date:</strong> {datetime.now().strftime("%Y-%m-%d | %H:%M:%S")}</p>
                
                <div class="summary-box">
                    <div class="stat"><div class="stat-number">{summary['total']}</div><div style="color: #8b949e">Total Findings</div></div>
                    <div class="stat"><div class="stat-number" style="color: #f85149">{summary['critical']}</div><div style="color: #8b949e">Critical</div></div>
                    <div class="stat"><div class="stat-number" style="color: #f0883e">{summary['high']}</div><div style="color: #8b949e">High</div></div>
                    <div class="stat"><div class="stat-number" style="color: #d29922">{summary['medium']}</div><div style="color: #8b949e">Medium</div></div>
                    <div class="stat"><div style="color: #8b949e">Health Posture</div><div class="stat-number" style="color: #3fb950">{summary['posture']}</div></div>
                </div>
        """
        
        if attack_graph:
            html_content += f"""
                <div class="attack-map">
                    <h2 style="margin-top:0;">⚡ Calculated Attack Path</h2>
                    <p style="color: #8b949e; margin-bottom: 20px;">The engine has identified the following potential kill-chain based on discovered vulnerabilities.</p>
                    <div class="mermaid">
{attack_graph}
                    </div>
                </div>
            """

        html_content += """
                <div class="ai-box">
                    <h2 style="margin-top:0;">🧠 AI Security Strategic Analysis</h2>
                    <p style="color: #8b949e; margin-bottom: 25px;">Engine analysis complete. Below are strategic insights and complex attack scenarios found by the AI logic.</p>
        """
        
        for insight in data.get("ai_insights", []):
            html_content += f"""
                    <div class="insight-item">
                        <div class="insight-title">{insight.get('title', 'Insight')}</div>
                        <div class="insight-observation">" {insight.get('observation', '')} "</div>
                        <div class="insight-action"><strong>Strategic Recommendation:</strong> {insight.get('action', '')}</div>
            """
            
            if insight.get('poc'):
                html_content += f"""
                        <div style="margin-top: 15px;">
                            <strong>Exploit Proof-of-Concept:</strong>
                            <pre style="margin-top: 5px; border-left: 4px solid #f85149;">{insight.get('poc')}</pre>
                        </div>
                """
                
            html_content += """
                    </div>
            """
            
        html_content += """
                </div>

                <h2>🔍 Vulnerability Details</h2>
        """
        
        for item in data.get("vulnerabilities", []):
            severity_class = item.get("severity", "info").lower()
            badge_class = f"badge-{severity_class}"
            
            html_content += f"""
            <div class="vuln {severity_class}">
                <h3><span class="badge {badge_class}">{item.get("severity").upper()}</span> {item.get("type")}</h3>
                <p style="margin-bottom: 5px;"><strong>Technical Risk:</strong> {item.get("risk_name", "N/A")}</p>
                <p style="font-family: monospace; color: #8b949e; background: #0d1117; padding: 5px; border-radius: 4px;">{item.get("url")}</p>
                
                <details>
                    <summary>Business Impact</summary>
                    <p style="color: #c9d1d9;">{item.get("impact", "No impact description provided.")}</p>
                </details>
                
                <details>
                    <summary>Technical Evidence</summary>
                    <pre>{item.get("evidence", "No evidence provided.")}</pre>
                </details>
            """
            
            if item.get("exploit_proof"):
                html_content += f"""
                <details open style="border-color: #f85149; margin-top: 15px;">
                    <summary style="color: #f85149; font-weight: 800;">🔥 ACTIVE EXPLOIT PROOF 🔥</summary>
                    <p style="color: #c9d1d9; font-size: 0.9em; margin-top: 8px;">The engine successfully executed an active payload against the target and extracted the following compromised data:</p>
                    <pre style="border-left: 4px solid #f85149; color: #ff7b72; font-weight: bold;">{item.get("exploit_proof")}</pre>
                </details>
                """

            html_content += """
                <details open style="border-color: #3fb950;">
                    <summary style="color: #3fb950;">Expert Remediation Guide</summary>
                    <ul style="color: #c9d1d9; margin-top: 10px;">
            """
            for sol in item.get("solution", []):
                html_content += f"<li>{sol}</li>"
            
            html_content += """
                    </ul>
                </details>
            </div>
            """
            
        html_content += """
            </div>
            <footer style="text-align: center; margin-top: 40px; color: #8b949e; font-size: 0.8em;">
                Generated by WebHunter Pro Framework &copy; 2023
            </footer>
        </body>
        </html>
        """
        
        try:
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(html_content)
            logger.success(f"HTML report generated: {filepath}")
            return filepath
        except Exception as e:
            logger.error(f"Failed to generate HTML report: {e}")
            return None
