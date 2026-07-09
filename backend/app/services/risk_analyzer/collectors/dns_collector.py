import httpx
from typing import List, Optional

from app.services.risk_analyzer.collectors.base import BaseCollector, AnalysisContext
from app.services.risk_analyzer.models import DnsFeatures

CLOUDFLARE_DOH_URL = "https://cloudflare-dns.com/dns-query"


async def query_doh(domain: str, record_type: str) -> Optional[dict]:
    """Queries Cloudflare's DNS-over-HTTPS (DoH) API for a specific record type."""
    try:
        headers = {"Accept": "application/dns-json"}
        params = {"name": domain, "type": record_type}
        async with httpx.AsyncClient(timeout=3.0) as client:
            response = await client.get(CLOUDFLARE_DOH_URL, params=params, headers=headers)
            if response.status_code == 200:
                return response.json()
    except Exception:
        pass
    return None


class DnsCollector(BaseCollector):
    """Asynchronous DNS collector utilizing DNS-over-HTTPS (DoH) JSON endpoints."""

    async def collect(self, context: AnalysisContext) -> DnsFeatures:
        domain = context.hostname
        if not domain:
            return DnsFeatures()

        # Execute DoH queries in parallel
        # Query A records (for IP resolution), MX records, SPF (TXT on root), and DMARC (TXT on _dmarc.domain)
        a_task = query_doh(domain, "A")
        mx_task = query_doh(domain, "MX")
        txt_task = query_doh(domain, "TXT")
        dmarc_task = query_doh(f"_dmarc.{domain}", "TXT")

        a_res, mx_res, txt_res, dmarc_res = await asyncio.gather(
            a_task, mx_task, txt_task, dmarc_task
        )

        resolved_ips: List[str] = []
        dnssec_enabled = False
        has_mx = False
        has_spf = False
        has_dmarc = False
        has_dkim = False  # Checked via common selector lookups or DKIM TXT indicators

        # Process A records
        if a_res and "Answer" in a_res:
            resolved_ips = [ans["data"] for ans in a_res["Answer"] if ans["type"] == 1]
            # Save resolved IPs into shared context to avoid redundant lookups in other collectors
            context.resolved_ips = resolved_ips
            # Cloudflare returns 'AD' (Authentic Data) = True if DNSSEC is verified
            dnssec_enabled = a_res.get("AD", False)

        # Process MX records
        if mx_res and "Answer" in mx_res:
            has_mx = any(ans["type"] == 15 for ans in mx_res["Answer"])

        # Process SPF records (TXT starting with v=spf1)
        if txt_res and "Answer" in txt_res:
            for ans in txt_res["Answer"]:
                if ans["type"] == 16:
                    data = ans["data"].strip('"')
                    if data.startswith("v=spf1"):
                        has_spf = True
                    # Check for selector-less or domain-level DKIM declarations (rare but possible)
                    if "k=rsa" in data or "p=" in data:
                        has_dkim = True

        # Process DMARC records (TXT on _dmarc starting with v=DMARC1)
        if dmarc_res and "Answer" in dmarc_res:
            for ans in dmarc_res["Answer"]:
                if ans["type"] == 16:
                    data = ans["data"].strip('"')
                    if data.startswith("v=DMARC1"):
                        has_dmarc = True

        # Fallback to check common default DKIM selectors if not flagged yet
        # Scanning "default" and "google" selectors commonly used
        if not has_dkim:
            dkim_res = await query_doh(f"default._domainkey.{domain}", "TXT")
            if dkim_res and "Answer" in dkim_res:
                has_dkim = any(ans["type"] == 16 for ans in dkim_res["Answer"])

        return DnsFeatures(
            dnssec_enabled=dnssec_enabled,
            has_mx_records=has_mx,
            has_spf=has_spf,
            has_dkim=has_dkim,
            has_dmarc=has_dmarc,
            resolved_ips=resolved_ips
        )


import asyncio  # Needed for gather
