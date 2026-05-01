import re

class ContextAnalyzer:
    def __init__(self):
        self.error_patterns = {
            "sql": [
                r"SQL syntax.*MySQL",
                r"Warning.*mysql_.*",
                r"valid MySQL result",
                r"MySqlClient\.",
                r"PostgreSQL.*ERROR",
                r"Warning.*pg_.*",
                r"valid PostgreSQL result",
                r"Npgsql\.",
                r"Driver.* SQLServer",
                r"OLE DB.* SQL Server",
                r"SQLServer JDBC Driver",
                r"Microsoft SQL Native Client error",
                r"Oracle error",
                r"Oracle.*Driver",
                r"Warning.*oci_.*",
                r"Warning.*ora_.*"
            ],
            "php": [
                r"PHP Parse error",
                r"PHP Warning",
                r"PHP Error"
            ],
            "java": [
                r"java\.lang\.NullPointerException",
                r"javax\.servlet\.ServletException"
            ]
        }

    def analyze_response(self, response, payload=None):
        """
        Analyze the response for errors, reflections, etc.
        """
        if not response:
            return {}

        results = {
            "status_code": response.status_code,
            "length": len(response.text),
            "errors": [],
            "reflections": []
        }

        # Check for errors
        for error_type, patterns in self.error_patterns.items():
            for pattern in patterns:
                if re.search(pattern, response.text, re.IGNORECASE):
                    results["errors"].append({"type": error_type, "pattern": pattern})

        # Check for payload reflection
        if payload and payload in response.text:
            results["reflections"].append(payload)

        return results

    def is_different(self, base_response, new_response):
        """
        Compare two responses to see if they are significantly different.
        """
        if not base_response or not new_response:
            return False

        # Simple length check (can be improved with diffing)
        if abs(len(base_response.text) - len(new_response.text)) > 50:
            return True
            
        if base_response.status_code != new_response.status_code:
            return True

        return False
