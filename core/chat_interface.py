import json
import sys
import os
import requests
from colorama import Fore, Style

class ChatInterface:
    def __init__(self, report_path, use_ollama=False):
        self.report_path = report_path
        self.use_ollama = use_ollama
        self.history = []
        self.ollama_url = "http://localhost:11434/api/chat"
        self.model = "mistral"
            
        if not self.use_ollama:
            print(f"{Fore.RED}[!] You must provide the --ollama flag to use the interactive AI chat.{Style.RESET_ALL}")
            sys.exit(1)

    def _load_report(self):
        if not os.path.exists(self.report_path):
            print(f"{Fore.RED}[!] Report file not found: {self.report_path}{Style.RESET_ALL}")
            sys.exit(1)
            
        try:
            with open(self.report_path, "r") as f:
                return json.load(f)
        except Exception as e:
            print(f"{Fore.RED}[!] Failed to parse JSON report: {e}{Style.RESET_ALL}")
            sys.exit(1)

    def start(self):
        print(f"\n{Fore.CYAN}[*] Initializing WebHunter Pro AI Chat Interface (Local Ollama Engine)...{Style.RESET_ALL}")
        
        # Fast test to ensure Ollama is accessible before loading dense reports
        try:
            requests.get("http://localhost:11434/", timeout=3)
        except requests.exceptions.ConnectionError:
            print(f"{Fore.RED}[!] Failed to connect to Ollama at {self.ollama_url}. Is the service running locally?{Style.RESET_ALL}")
            sys.exit(1)

        report_data = self._load_report()
        
        target = report_data.get("target", "Unknown")
        print(f"{Fore.CYAN}[*] Loaded scan data for target: {target}{Style.RESET_ALL}")
        
        system_prompt = (
            "You are an expert offensive security and devsecops engineer acting as an interactive consultant. "
            "A user has just run a vulnerability scan using WebHunter Pro against a target. "
            "Below is the exact JSON output of the scan containing recon data, discovered technologies, vulnerabilities, and initial AI insights. "
            "The user will now chat with you to ask questions about the report, seek deeper remediation advice for specific stacks, or ask for exploit payloads. "
            "Always be helpful, highly technical, and precise. When providing code or terminal commands, use markdown codeblocks.\n\n"
            f"=== SCAN REPORT DATA ===\n{json.dumps(report_data)}\n========================="
        )
        
        self.history.append({"role": "system", "content": system_prompt})
        
        print(f"\n{Fore.GREEN}[+] Chat session started using model '{self.model}'. Type 'exit' or 'quit' to end the session.{Style.RESET_ALL}\n")
        
        while True:
            try:
                user_input = input(f"{Fore.YELLOW}You > {Style.RESET_ALL}")
                if user_input.lower() in ['exit', 'quit']:
                    print(f"\n{Fore.CYAN}[*] Ending chat session. Goodbye!{Style.RESET_ALL}")
                    break
                    
                if not user_input.strip():
                    continue
                    
                self.history.append({"role": "user", "content": user_input})
                
                print(f"{Fore.CYAN}AI Analyst > {Style.RESET_ALL}", end="", flush=True)
                
                payload = {
                    "model": self.model,
                    "messages": self.history,
                    "stream": True,
                    "options": {
                        "temperature": 0.5
                    }
                }
                
                with requests.post(self.ollama_url, json=payload, stream=True) as response:
                    response.raise_for_status()
                    full_response = ""
                    
                    for line in response.iter_lines():
                        if line:
                            # Parse each chunk from Ollama
                            chunk = json.loads(line.decode('utf-8'))
                            content = chunk.get("message", {}).get("content", "")
                            
                            if content:
                                full_response += content
                                print(content, end="", flush=True)
                                
                            if chunk.get("done", False):
                                break
                                
                print() # Newline after response completes
                self.history.append({"role": "assistant", "content": full_response})
                
            except KeyboardInterrupt:
                print(f"\n\n{Fore.CYAN}[*] Session interrupted by user. Goodbye!{Style.RESET_ALL}")
                break
            except requests.exceptions.ConnectionError:
                print(f"\n{Fore.RED}[!] Connection to Ollama lost. Please ensure the service is still running.{Style.RESET_ALL}")
            except Exception as e:
                print(f"\n{Fore.RED}[!] An error occurred communicating with Ollama: {e}{Style.RESET_ALL}")
