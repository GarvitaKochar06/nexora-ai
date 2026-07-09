import re
from urllib.parse import urlparse


class URLValidator:
    """Core domain validation component for website URLs."""

    def clean_url(self, url: str) -> str:
        """Sanitizes and normalizes the incoming URL string.
        
        If the scheme is missing, defaults to https://.
        """
        stripped = url.strip()
        # If the URL starts with an absolute/relative path or missing scheme
        if not re.match(r'^https?://', stripped, re.IGNORECASE):
            return f"https://{stripped}"
        return stripped

    def is_valid_syntax(self, url: str) -> bool:
        """Verifies if the URL is syntactically sound and has HTTP/HTTPS protocols."""
        try:
            parsed = urlparse(url)
            if parsed.scheme.lower() not in ("http", "https"):
                return False
            if not parsed.netloc:
                return False
            
            hostname = parsed.hostname
            if not hostname:
                return False
                
            # Allow localhost and standard IP addresses
            if hostname.lower() == "localhost" or re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', hostname):
                return True
                
            # Standard RFC 1035 domain name validation pattern
            domain_pattern = r'^([a-zA-Z0-9](([a-zA-Z0-9-]){0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$'
            return bool(re.match(domain_pattern, hostname))
        except Exception:
            return False

    def validate(self, url: str) -> str:
        """Validates the URL fully and returns a cleaned version.
        
        Raises:
            ValueError: If the URL is empty or invalid.
        """
        if not url:
            raise ValueError("URL cannot be empty.")
            
        cleaned = self.clean_url(url)
        if not self.is_valid_syntax(cleaned):
            raise ValueError(f"The provided URL '{url}' is invalid. Please specify a valid HTTP or HTTPS address.")
        return cleaned
