# 🛡️ WebHunter Pro

<div align="center">
  <img src="https://img.shields.io/badge/Version-1.0-blue?style=for-the-badge&logo=appveyor" />
  <img src="https://img.shields.io/badge/Python-3.10+-yellow?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/License-MIT-success?style=for-the-badge" />
  <img src="https://img.shields.io/badge/AI-Ollama_Ready-orange?style=for-the-badge" />
</div>

<br/>

**WebHunter Pro** is a complete, production-ready command-line web penetration testing framework. It is designed to be a unified security framework that re-implements the core logic of popular tools into a single scanning engine, heavily inspired by CEH (Certified Ethical Hacker) methodologies.

## 🚀 Key Features

### 🔍 Reconnaissance & Discovery
- **Subdomain Enumeration**: Passive enumeration using multiple sources and DNS brute-forcing.
- **Directory & Endpoint Discovery**: Wordlist-based discovery with extension fuzzing.
- **JavaScript Endpoint Extraction**: Crawls and extracts exposed endpoints from JS files.
- **Technology Fingerprinting**: Detects web servers, languages, frameworks, and CMS.
- **WAF Detection & Evasion**: Identifies Web Application Firewalls to adapt scanning payloads.
- **Cloud-Native Misconfiguration**: Enumerates open S3 buckets, Azure Blobs, and GCS buckets.

### 🛡️ Vulnerability Scanning (CEH Tiers)
- **Core Tiers**:
  - SQL Injection (Error, Boolean, Time-based)
  - XSS (Context-aware)
  - SSTI (Multi-engine detection)
  - Command Injection & CSRF Analysis
  - Deep JWT Cracking and Manipulation
- **Tier 1 (Critical)**: XXE, SSRF, Deserialization, LDAP Injection, Open Redirects.
- **Tier 2 (High)**: Clickjacking, Cookie Poisoning, Hidden Field Manipulation, HTTP Request Smuggling, XSPA.
- **Tier 3 (Informational)**: WebSocket Hijacking, Denial of Service (DoS) Misconfigurations.

### ⚔️ Active Exploitation Mode
WebHunter Pro features a highly dangerous **Active Exploitation mode** (`--exploit`). While standard modes focus on safe, passive detection, Exploitation mode deploys aggressive payloads to verify the impact and extract breached data.

### 🧠 Private AI Analysis (Local Ollama)
Integrated AI Chat mode powered by Ollama. Analyze scan results and ask natural language questions about vulnerabilities with a **100% private, locally-hosted LLM**.
- Visual Attack Path Mapping
- Interactive Chat Interface

### 📊 Professional Reporting
Generates comprehensive HTML, JSON, and CSV reports, featuring Executive Summaries, Visual Attack Paths, and remediation advice.

## 📦 Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/yourusername/webhunter.git
   cd webhunter
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. (Optional) Install Ollama for AI analysis features.

## ⚡ How to Use the Tool (Quick Start)

Run the help menu to see all available arguments:
```bash
python webhunter_cli.py --help
```

**1. The "Kitchen Sink" Scan (Highly Recommended)**
This command fires **every** advanced feature simultaneously. It will enumerate subdomains, use Ollama for Local AI insights, execute active exploits, suppress noisy terminal logs, and generate a beautiful HTML report:
```bash
python webhunter_cli.py -u http://target.com --subs --exploit --ollama -q --html
```

**2. Standard Passive Scan (Balanced Mode)**
This is the safest baseline. It scans for vulnerabilities without actively breaking anything or running AI:
```bash
python webhunter_cli.py -u http://target.com --html
```

**3. Advanced Reconnaissance Only**
Use this to hunt for Cloud Misconfigurations (S3 Buckets/Firebase), WAF Firewalls, and Subdomains on a target without actually attacking it:
```bash
python webhunter_cli.py -u http://target.com --subs
```

**4. Interactive AI Chat Analysis**
After you run a scan, you can drop into a ChatGPT-style terminal using your local Ollama AI to ask questions about the vulnerabilities WebHunter discovered. 
```bash
python webhunter_cli.py --chat reports/your_report.json --ollama
```

Interactive AI Chat Analysis:
```bash
python webhunter_cli.py --chat reports/scan_report.json --ollama
```

## 📖 Documentation
- [Usage Guide](docs/USAGE.md)
- [Architecture & Modules](docs/ARCHITECTURE.md)
- [Troubleshooting](TROUBLESHOOTING.md)

## ⚠️ Disclaimer

This tool is strictly for educational and authorized penetration testing purposes only. The user is solely responsible for obtaining explicit permission before scanning or exploiting any target.
