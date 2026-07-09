import asyncio
import re
import socket
from datetime import datetime
from typing import Any, Dict, Optional

from app.services.risk_analyzer.collectors.base import BaseCollector, AnalysisContext
from app.services.risk_analyzer.models import WhoisFeatures


def query_whois_socket(domain: str, server: str = "whois.iana.org") -> str:
    """Performs raw TCP socket query to a WHOIS server on port 43."""
    try:
        with socket.create_connection((server, 43), timeout=3.0) as sock:
            sock.sendall(f"{domain}\r\n".encode("utf-8"))
            response = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                response.append(data.decode("utf-8", errors="ignore"))
            return "".join(response)
    except Exception:
        return ""


def parse_whois_date(date_str: str) -> Optional[datetime]:
    """Tries parsing WHOIS date string using standard ISO and registry formats."""
    # Strip any trailing timezones or letters
    clean_str = date_str.strip().split()[0]
    clean_str = re.sub(r"[TZ]", " ", clean_str).strip()
    
    formats = ("%Y-%m-%d", "%d-%b-%Y", "%Y/%m/%d", "%d.%m.%Y", "%Y-%m-%dT%H:%M:%S")
    for fmt in formats:
        try:
            return datetime.strptime(clean_str, fmt)
        except ValueError:
            continue
    return None


def fetch_whois_details(domain: str) -> Dict[str, Any]:
    """Connects to root registry, tracks referrals, and queries domain registration details."""
    details = {
        "domain_age_days": None,
        "creation_date": None,
        "updated_date": None,
        "expiration_date": None,
        "registrar": None,
        "is_newly_registered": False,
    }

    # Extract base domain (e.g. support.google.com -> google.com)
    parts = domain.split(".")
    if len(parts) > 2:
        # Handle standard subdomains
        base_domain = ".".join(parts[-2:])
    else:
        base_domain = domain

    # Step 1: Query IANA to resolve the referred registrar server
    iana_response = query_whois_socket(base_domain, "whois.iana.org")
    if not iana_response:
        return details

    refer_match = re.search(r"refer:\s+(\S+)", iana_response, re.IGNORECASE)
    whois_match = re.search(r"whois:\s+(\S+)", iana_response, re.IGNORECASE)
    server = refer_match.group(1) if refer_match else (whois_match.group(1) if whois_match else None)

    if not server:
        # Fallback servers based on common TLDs
        tld = base_domain.split(".")[-1]
        if tld in ("com", "net"):
            server = "whois.verisign-grs.com"
        elif tld == "org":
            server = "whois.pir.org"
        else:
            server = "whois.iana.org"

    # Step 2: Query the referred WHOIS server for full data
    registry_response = query_whois_socket(base_domain, server)
    if not registry_response:
        registry_response = iana_response

    # Step 3: Match fields using regular expressions
    c_match = re.search(r"(?:Creation Date|Created On|Created|Registration Time):\s*([^\r\n]+)", registry_response, re.IGNORECASE)
    e_match = re.search(r"(?:Registry Expiry Date|Expiration Date|Expires On|Expires|Expiry Date):\s*([^\r\n]+)", registry_response, re.IGNORECASE)
    u_match = re.search(r"(?:Updated Date|Last Updated|Updated):\s*([^\r\n]+)", registry_response, re.IGNORECASE)
    r_match = re.search(r"(?:Registrar|Sponsoring Registrar):\s*([^\r\n]+)", registry_response, re.IGNORECASE)

    if r_match:
        details["registrar"] = r_match.group(1).strip()

    if c_match:
        c_date = parse_whois_date(c_match.group(1))
        if c_date:
            details["creation_date"] = c_date.strftime("%Y-%m-%d")
            age = (datetime.utcnow() - c_date).days
            details["domain_age_days"] = max(0, age)
            details["is_newly_registered"] = age < 30

    if e_match:
        e_date = parse_whois_date(e_match.group(1))
        if e_date:
            details["expiration_date"] = e_date.strftime("%Y-%m-%d")

    if u_match:
        u_date = parse_whois_date(u_match.group(1))
        if u_date:
            details["updated_date"] = u_date.strftime("%Y-%m-%d")

    return details


class WhoisCollector(BaseCollector):
    """Collector wrapper that runs blocking WHOIS socket queries in a thread pool."""

    async def collect(self, context: AnalysisContext) -> WhoisFeatures:
        if not context.hostname:
            return WhoisFeatures()

        loop = asyncio.get_event_loop()
        details = await loop.run_in_executor(None, fetch_whois_details, context.hostname)

        return WhoisFeatures(
            domain_age_days=details["domain_age_days"],
            creation_date=details["creation_date"],
            updated_date=details["updated_date"],
            expiration_date=details["expiration_date"],
            registrar=details["registrar"],
            is_newly_registered=details["is_newly_registered"]
        )
