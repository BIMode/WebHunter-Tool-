from http.server import BaseHTTPRequestHandler, HTTPServer
import json

class VulnerableServer(BaseHTTPRequestHandler):
    def do_GET(self):
        # 1. Feature Demonstration: WAF Detection
        # We simulate what a Cloudflare server block looks like
        if "script" in self.path.lower() or "etc/passwd" in self.path.lower():
            self.send_response(403)
            self.send_header('Server', 'cloudflare')
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<h1>Cloudflare: Access Denied</h1>")
            return

        # 2. Feature Demonstration: Attack Path Mapping & Directory Exposure
        if self.path == '/backup':
            self.send_response(200)
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            self.wfile.write(b"Index of /backup: database.sql, passwords.txt")
            return

        # Simulate a vulnerable Command Injection endpoint to chain with the backup
        if self.path.startswith('/ping?ip='):
            self.send_response(200)
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            # If the engine throws 'whoami' or 'root', we reflect it to prove CMDi
            if "whoami" in self.path or "id" in self.path:
                self.wfile.write(b"uid=0(root) gid=0(root) groups=0(root)")
            else:
                self.wfile.write(b"PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.")
            return

        # 3. Feature Demonstration: Deep JWT Cracker
        # We inject a weak JWT token into the cookies
        # Header: {"alg":"HS256","typ":"JWT"} // Payload: {"user":"admin"} // Weak Signature signed with "secret"
        jwt_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ.O_m6Xh1tK040D_aPj1b8CWee4H_M21WlEv9i5h7qK6Y"
        
        self.send_response(200)
        self.send_header('Content-type', 'text/html')
        self.send_header('Set-Cookie', f"session={jwt_token}")
        self.end_headers()
        self.wfile.write(b"<h1>Welcome to the internal portal</h1>")

if __name__ == '__main__':
    server_address = ('', 8081)
    httpd = HTTPServer(server_address, VulnerableServer)
    print("Starting vulnerable test server on port 8081...")
    httpd.serve_forever()
