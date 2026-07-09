import socket
import ssl
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse
import httpx

from app.services.risk_analyzer.models import WebsiteFeatures


class FeatureExtractor:
    """Module responsible for collecting website features and metadata from network sources."""

    def __init__(self):
        self.security_headers = [
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy"
        ]

    def check_ssl_certificate(self, hostname: str) -> Tuple[bool, Optional[int]]:
        """Connects to the server over port 443 to retrieve the peer certificate details.
        
        Returns:
            A tuple of (has_valid_ssl, remaining_days).
        """
        try:
            context = ssl.create_default_context()
            # Set a connection timeout of 3 seconds
            with socket.create_connection((hostname, 443), timeout=3.0) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    if not cert:
                        return False, None
                    
                    expire_date_str = cert.get('notAfter')
                    if not expire_date_str:
                        return True, None
                    
                    # Normalize whitespace (handles double spaces for single-digit days)
                    normalized_date_str = " ".join(expire_date_str.split())
                    expire_date = datetime.strptime(normalized_date_str, "%b %d %H:%M:%S %Y %Z")
                    remaining_days = (expire_date - datetime.utcnow()).days
                    return True, max(0, remaining_days)
        except Exception:
            return False, None

    async def extract(self, url: str) -> WebsiteFeatures:
        """Orchestrates feature extraction by querying network headers and certificates."""
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        is_https = parsed.scheme.lower() == "https"
        
        has_valid_ssl = False
        ssl_expiry_days = None
        
        # Check SSL certificate if hostname is available
        if hostname:
            has_valid_ssl, ssl_expiry_days = self.check_ssl_certificate(hostname)
        
        headers_dict: Dict[str, str] = {}
        missing_headers: List[str] = []
        
        try:
            # Perform a GET request to extract headers
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
                response = await client.get(url)
                
                # Normalize header keys to lowercase
                for k, v in response.headers.items():
                    headers_dict[k.lower()] = v
                
                # Check security headers
                for header in self.security_headers:
                    if header.lower() not in headers_dict:
                        missing_headers.append(header)
                
                # Update HTTPS status in case redirect landed on HTTPS
                is_https = response.url.scheme.lower() == "https"
        except httpx.RequestError:
            # If the site is unreachable, assume all security headers are missing
            missing_headers = list(self.security_headers)
            
        return WebsiteFeatures(
            url=url,
            is_https=is_https,
            has_valid_ssl=has_valid_ssl,
            ssl_expiry_days=ssl_expiry_days,
            headers=headers_dict,
            missing_security_headers=missing_headers
        )
