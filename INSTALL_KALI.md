# Running WebHunter Pro on Kali Linux

## Prerequisites
WebHunter Pro requires **Python 3.9+**. Kali Linux usually comes with Python 3 pre-installed.

## Installation Steps

1.  **Transfer the Project**
    Copy the `webhunter` folder from your Windows machine to your Kali Linux machine.
    -   If using a VM: Drag and drop or use Shared Folders.
    -   If using WSL: Access the Windows drive via `/mnt/c/`.

2.  **Navigate to the Directory**
    Open a terminal in Kali and move to the project folder:
    ```bash
    cd /path/to/webhunter
    ```

3.  **Set Up a Virtual Environment (Recommended)**
    It's best practice to use a virtual environment to avoid conflicts with system packages.
    ```bash
    python3 -m venv venv
    source venv/bin/activate
    ```

4.  **Install Dependencies**
    Install the required Python packages:
    ```bash
    pip install -r requirements.txt
    ```

## Usage

Run the tool using `python` (or `python3`):

```bash
# Basic Scan
python webhunter_cli.py -u https://example.com

# Full Scan (Subdomains + All Reports)
python webhunter_cli.py -u https://example.com --subs --json --html --csv

# Advanced Scan (High Level + More Threads)
python webhunter_cli.py -u https://example.com --level 3 --threads 20
```

## Troubleshooting

-   **Permission Denied**: If you get a permission error when writing reports, ensure you have ownership of the folder:
    ```bash
    sudo chown -R $USER:$USER .
    ```
-   **Missing Module**: If `pip` fails to install some packages, you might need system dependencies:
    ```bash
    sudo apt update
    sudo apt install python3-dev build-essential
    ```
