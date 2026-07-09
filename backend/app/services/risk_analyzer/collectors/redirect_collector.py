import httpx
from urllib.parse import urlparse

from app.services.risk_analyzer.collectors.base import BaseCollector, AnalysisContext
from app.services.risk_analyzer.models import RedirectFeatures


class RedirectCollector(BaseCollector):
    """Collector evaluating redirect chain metrics, protocol changes, and domain boundaries."""

    async def collect(self, context: AnalysisContext) -> RedirectFeatures:
        response = context.shared_data.get("http_response")
        
        # If response was not fetched by the HTTP collector, run a quick request to inspect redirects
        if not response:
            try:
                async with httpx.AsyncClient(timeout=4.0, follow_redirects=True) as client:
                    response = await client.get(context.url)
            except Exception:
                return RedirectFeatures(redirect_count=0, has_protocol_downgrade=False)

        redirect_count = len(response.history)
        has_protocol_downgrade = False
        cross_domain_redirects = []

        # Original domain parsing
        original_host = context.hostname.lower()
        
        # Trace redirect chain history
        # history has elements from oldest redirect response to newest
        previous_scheme = context.scheme
        for resp in response.history:
            u_parsed = urlparse(str(resp.url))
            curr_host = u_parsed.hostname or ""
            curr_scheme = u_parsed.scheme.lower()
            
            # Check protocol downgrade (e.g. HTTPS -> HTTP)
            if previous_scheme == "https" and curr_scheme == "http":
                has_protocol_downgrade = True
                
            # Check cross-domain redirect boundary
            if curr_host.lower() != original_host and curr_host.lower() not in cross_domain_redirects:
                cross_domain_redirects.append(curr_host.lower())
                
            previous_scheme = curr_scheme

        # Verify final destination URL
        final_parsed = urlparse(str(response.url))
        final_host = final_parsed.hostname or ""
        final_scheme = final_parsed.scheme.lower()

        if previous_scheme == "https" and final_scheme == "http":
            has_protocol_downgrade = True

        if final_host.lower() != original_host and final_host.lower() not in cross_domain_redirects:
            cross_domain_redirects.append(final_host.lower())

        return RedirectFeatures(
            redirect_count=redirect_count,
            has_protocol_downgrade=has_protocol_downgrade,
            cross_domain_redirects=cross_domain_redirects
        )
