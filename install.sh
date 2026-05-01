#!/bin/bash

echo -e "\033[1;36m[*] Installing Ollama AI Engine for Linux...\033[0m"
curl -fsSL https://ollama.com/install.sh | sh

echo -e "\n\033[1;36m[*] Pulling the specific Llama3 model used by WebHunter Pro...\033[0m"
ollama pull llama3

echo -e "\n\033[1;32m[+] Installation Complete! You can now run WebHunter Pro with the --ollama flag.\033[0m"
