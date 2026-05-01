# Troubleshooting WebHunter Pro

## Common Installation Issues

### 1. "Temporary failure in name resolution" (Kali Linux)
This error means your Kali machine cannot connect to the internet or resolve domain names.

**Fix 1: Check Internet Connection**
Run this command to see if you can reach the internet:
```bash
ping -c 4 google.com
```
If this fails, your network adapter is likely misconfigured.

**Fix 2: Update DNS Nameservers**
1.  Open `/etc/resolv.conf`:
    ```bash
    sudo nano /etc/resolv.conf
    ```
2.  Add Google's DNS servers:
    ```
    nameserver 8.8.8.8
    nameserver 8.8.4.4
    ```
3.  Save (Ctrl+O, Enter) and Exit (Ctrl+X).
4.  Try `pip install` again.

**Fix 3: VM Network Settings (VirtualBox/VMware)**
-   If using **VirtualBox**: Go to Settings > Network. Change "Attached to" from **NAT** to **Bridged Adapter** (or vice versa).
-   Toggle the network adapter off and on in the Kali VM.

### 2. "ModuleNotFoundError"
If you see this error when running the tool, it means dependencies aren't installed.
-   Ensure you activated your virtual environment: `source venv/bin/activate`
-   Run `pip install -r requirements.txt` again.

### 3. Permission Denied
If the tool cannot write reports:
```bash
sudo chown -R $USER:$USER reports/
```
