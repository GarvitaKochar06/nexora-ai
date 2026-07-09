import httpx

from app.services.risk_analyzer.collectors.base import BaseCollector, AnalysisContext
from app.services.risk_analyzer.models import ReputationFeatures


class ReputationCollector(BaseCollector):
    """Collector querying IP info repositories and threat feeds for safety evaluations."""

    async def collect(self, context: AnalysisContext) -> ReputationFeatures:
        ip = context.resolved_ips[0] if context.resolved_ips else None
        
        is_blacklisted = False
        blacklist_sources = []
        asn = None
        isp = None
        hosting_type = "unknown"
        ip_reputation = 0
        
        # 1. Gather IP and ISP/ASN metrics via public endpoint
        if ip:
            try:
                # Use ip-api.com for keyless geolocation and organization lookup
                async with httpx.AsyncClient(timeout=2.0) as client:
                    response = await client.get(f"http://ip-api.com/json/{ip}")
                    if response.status_code == 200:
                        data = response.json()
                        if data.get("status") == "success":
                            isp = data.get("isp")
                            asn = data.get("as")
                            org_lower = (data.get("org") or "").lower()
                            isp_lower = (isp or "").lower()
                            
                            # Categorize hosting environment
                            cloud_indicators = [
                                "cloud", "hosting", "server", "digitalocean", "aws", 
                                "amazon", "google", "linode", "ovh", "hetzner", 
                                "vps", "azure", "alibaba", "datacenter"
                            ]
                            if any(ind in org_lower or ind in isp_lower for ind in cloud_indicators):
                                hosting_type = "datacenter"
                            else:
                                hosting_type = "isp"
            except Exception:
                # Fallback on connection errors
                pass

        # 2. Query URLhaus API from abuse.ch to evaluate blacklisting status
        if context.hostname:
            try:
                async with httpx.AsyncClient(timeout=2.0) as client:
                    response = await client.post(
                        "https://urlhaus-api.abuse.ch/v1/host/",
                        data={"host": context.hostname}
                    )
                    if response.status_code == 200:
                        res_data = response.json()
                        # If query_status is 'ok', it found records in database
                        if res_data.get("query_status") == "ok":
                            # Check URLhaus blacklist status
                            urlhaus_status = res_data.get("blacklisted")
                            # It returns strings or boolean depending on schema version
                            if urlhaus_status == "blacklisted" or urlhaus_status is True:
                                is_blacklisted = True
                                blacklist_sources.append("abuse.ch URLhaus")
                                ip_reputation = 90
            except Exception:
                # Bypasses network blocks/failures gracefully
                pass
                
        return ReputationFeatures(
            is_blacklisted=is_blacklisted,
            blacklist_sources=blacklist_sources,
            ip_reputation_score=ip_reputation,
            asn=asn,
            isp=isp,
            hosting_provider_type=hosting_type
        )
