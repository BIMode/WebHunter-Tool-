# WebHunter Pro Architecture

WebHunter Pro leverages a highly modular architecture designed for performance, extensibility, and concurrent execution.

## Core Engine (`core/`)

- **`Engine` (`core/engine.py`)**: The central orchestrator. It manages the run-loop for Recon, Discovery, and Vulnerability modules, passing URLs and parameters between phases.
- **`PayloadEngine` (`core/payload_engine.py`)**: Responsible for fetching, generating, and mutating payloads based on the module (`--level`). Supports WAF evasion encodings.
- **`TargetManager` (`core/target_manager.py`)**: Tracks endpoints, discovered parameters, and subdomains to prevent redundant scanning.
- **`ChatInterface` (`core/chat_interface.py`)**: Handles the Ollama-powered local LLM interactions for post-scan analysis.

## Module Ecosystem (`modules/`)

All modules inherit from a standardized base class and are registered with the `Engine` at runtime.

### 1. Reconnaissance (`modules/recon/`)
Executes first. Gathers broad target intelligence.
- `SubdomainEnumerator`, `DNSEnumerator`, `TechFingerprinter`, `WAFDetector`, `CloudEnumerator`.

### 2. Discovery (`modules/discovery/`)
Crawls and identifies specific attack surfaces.
- `DirectoryEnumerator`, `ParamDiscoverer`, `JSEndpointExtractor`.

### 3. Vulnerability Scanners (`modules/vulns/`)
Receives targets from Discovery and attempts payloads.
Divided into impact tiers:
- **Core**: SQLi, XSS, SSRF, JWT, CSRF, etc.
- **Tier 1 (Critical)**: Deserialization, XXE, LDAP.
- **Tier 2 (High)**: Request Smuggling, Clickjacking, HTTP Parameter Pollution.
- **Tier 3 (Informational)**: WebSocket Hijacking, DoS Misconfigs.

## Reporting (`core/reporters/`)
Aggregates findings into structured formats. The HTML reporter specifically maps findings into a **Visual Attack Path**, correlating initial access logic to deep exploitation points based on the severity and module chaining.
