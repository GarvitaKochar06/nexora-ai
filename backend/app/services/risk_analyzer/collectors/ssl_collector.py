import asyncio
import socket
import ssl
from datetime import datetime
from typing import Any, Dict

from app.services.risk_analyzer.collectors.base import BaseCollector, AnalysisContext
from app.services.risk_analyzer.models import SslFeatures


def try_fetch_unverified_cert(hostname: str, details: Dict[str, Any]) -> Dict[str, Any]:
    """Helper to extract certificate details even if validation failed."""
    try:
        context = ssl._create_unverified_context()
        with socket.create_connection((hostname, 443), timeout=3.0) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                if cipher and not details.get("cipher_suite"):
                    details["cipher_suite"] = cipher[0]
                if cert:
                    issuer_dict = dict(x[0] for x in cert.get("issuer", ()))
                    details["issuer"] = issuer_dict.get("commonName") or issuer_dict.get("organizationName")
                    expire_date_str = cert.get("notAfter")
                    if expire_date_str:
                        normalized_date_str = " ".join(expire_date_str.split())
                        expire_date = datetime.strptime(normalized_date_str, "%b %d %H:%M:%S %Y %Z")
                        remaining_days = (expire_date - datetime.utcnow()).days
                        details["ssl_expiry_days"] = remaining_days
                        details["is_expired"] = remaining_days <= 0
    except Exception:
        # Silently capture if the domain doesn't open port 443 without verification either
        details["has_ssl"] = False
    return details


def fetch_ssl_details(hostname: str) -> Dict[str, Any]:
    """Blocking synchronous SSL details query wrapper."""
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    
    details = {
        "has_ssl": False,
        "issuer": None,
        "ssl_expiry_days": None,
        "is_expired": False,
        "is_self_signed": False,
        "domain_mismatch": False,
        "cipher_suite": None,
    }
    
    try:
        with socket.create_connection((hostname, 443), timeout=3.0) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                
                details["has_ssl"] = True
                if cipher:
                    details["cipher_suite"] = cipher[0]
                
                if cert:
                    issuer_dict = dict(x[0] for x in cert.get("issuer", ()))
                    details["issuer"] = issuer_dict.get("commonName") or issuer_dict.get("organizationName")
                    
                    expire_date_str = cert.get("notAfter")
                    if expire_date_str:
                        normalized_date_str = " ".join(expire_date_str.split())
                        expire_date = datetime.strptime(normalized_date_str, "%b %d %H:%M:%S %Y %Z")
                        remaining_days = (expire_date - datetime.utcnow()).days
                        details["ssl_expiry_days"] = max(0, remaining_days)
                        details["is_expired"] = remaining_days <= 0
                        
    except ssl.SSLCertVerificationError as e:
        details["has_ssl"] = True
        err_msg = str(e).lower()
        if "self-signed" in err_msg or "self signed" in err_msg:
            details["is_self_signed"] = True
        if "hostname" in err_msg or "doesn't match" in err_msg:
            details["domain_mismatch"] = True
            
        # Try extracting properties by bypassing handshake verification
        details = try_fetch_unverified_cert(hostname, details)
        
    except Exception:
        # Bypasses connection refusals or socket timeout, keeping has_ssl=False
        details["has_ssl"] = False
        
    return details


class SslCollector(BaseCollector):
    """Collector wrapper that runs blocking socket-level SSL checks in a thread pool."""

    async def collect(self, context: AnalysisContext) -> SslFeatures:
        if not context.hostname:
            return SslFeatures(has_ssl=False)

        # Run socket certificate collection in a background thread to prevent blocking the event loop
        loop = asyncio.get_event_loop()
        details = await loop.run_in_executor(None, fetch_ssl_details, context.hostname)

        return SslFeatures(
            has_ssl=details["has_ssl"],
            issuer=details["issuer"],
            ssl_expiry_days=details["ssl_expiry_days"],
            is_expired=details["is_expired"],
            is_self_signed=details["is_self_signed"],
            domain_mismatch=details["domain_mismatch"],
            cipher_suite=details["cipher_suite"]
        )
