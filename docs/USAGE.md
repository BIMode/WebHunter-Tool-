# WebHunter Pro - Usage Guide

WebHunter Pro is initiated via the `webhunter_cli.py` script. The CLI provides immense flexibility for customizing scan depth, modules, and reporting.

## Basic Scanning
To start a basic scan against a target:
```bash
python webhunter_cli.py -u https://target.com
```

### Enable Reconnaissance 
Include Subdomain Enumeration:
```bash
python webhunter_cli.py -u https://target.com --subs
```

## Advanced Options

### Scan Level and Concurrency
You can adjust the scan depth and thread count:
```bash
python webhunter_cli.py -u https://target.com --level 3 --threads 20
```
- `--level` (1-3): Adjusts the thoroughness of discovery wordlists and vulnerability payloads.
- `--threads`: Increases parallel connections (Default: 10).

### Active Exploitation Mode
By default, WebHunter Pro runs in **Detection Only** mode. By passing the `--exploit` flag, WebHunter will attempt to actively exploit detected vulnerabilities and extract data. 
```bash
python webhunter_cli.py -u https://target.com --exploit
```
*Note: This mode is highly noisy and can cause disruptions. Use only with explicit permission.*

### Rate Limiting and Proxies
To bypass basic rate limits or pipe traffic through tools like Burp Suite:
```bash
python webhunter_cli.py -u https://target.com --proxy http://127.0.0.1:8080 --rate-limit 1.5
```
- `--rate-limit`: Delays each request by X seconds.

## Reporting

By default, WebHunter outputs reports to the `reports/` directory. You can specify different formats:
```bash
python webhunter_cli.py -u https://target.com --html --json --csv --output custom_reports_dir
```
The HTML report includes a **Visual Attack Path** mapping out complex exploitation scenarios.

## AI Interactive Chat & Analysis
WebHunter can integrate with a local instance of Ollama to analyze generated reports.

1. First, generate a JSON report from a scan.
2. Launch the chat interface:
```bash
python webhunter_cli.py --chat reports/webhunter_report_1234.json --ollama
```
This loads a localized terminal chat interface to question the LLM about findings, get customized remediation scripts, or request specific PoC exploits.
