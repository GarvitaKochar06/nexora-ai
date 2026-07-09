import asyncio
from app.schemas.risk_analyzer import RiskAnalysisRequest, RiskAnalysisResponse
from app.services.risk_analyzer.validator import URLValidator
from app.services.risk_analyzer.models import WebsiteFeatures
from app.services.risk_analyzer.collectors import (
    AnalysisContext,
    UrlAnalyzer,
    SslCollector,
    WhoisCollector,
    DnsCollector,
    HttpCollector,
    RedirectCollector,
    ReputationCollector,
    PortScanner,
)
from app.services.risk_analyzer.scoring.engine import RiskScoringEngine
from app.services.risk_analyzer.explainability.explainer import RiskExplainer
from app.services.risk_analyzer.utils.cache import cache_manager


class RiskAnalyzerService:
    """Orchestrator use-case coordinating website crawl parallel tasks, scoring, and caching."""

    def __init__(self):
        self.validator = URLValidator()
        self.url_analyzer = UrlAnalyzer()
        self.ssl_collector = SslCollector()
        self.whois_collector = WhoisCollector()
        self.dns_collector = DnsCollector()
        self.http_collector = HttpCollector()
        self.redirect_collector = RedirectCollector()
        self.reputation_collector = ReputationCollector()
        self.port_scanner = PortScanner()
        self.scorer = RiskScoringEngine()
        self.explainer = RiskExplainer()

    async def analyze(self, request: RiskAnalysisRequest) -> RiskAnalysisResponse:
        """Fully analyzes a URL using active and passive crawling techniques.
        
        Saves computed checks to cache to limit outbound connection counts.
        """
        cleaned_url = self.validator.validate(request.url)
        
        # Check cache (L1/L2)
        cache_key = f"website_risk:{cleaned_url}"
        cached_result = await cache_manager.get(cache_key)
        if cached_result:
            return RiskAnalysisResponse(**cached_result)

        # Create shared analysis context
        context = AnalysisContext(cleaned_url)

        # Step A: Perform DNS queries, URL analysis, and retrieve HTTP response headers in parallel
        dns_task = self.dns_collector.collect(context)
        url_task = self.url_analyzer.collect(context)
        http_task = self.http_collector.collect(context)

        dns_features, url_features, http_output = await asyncio.gather(
            dns_task, url_task, http_task
        )
        header_features, exposure_features_base = http_output

        # Step B: Perform WHOIS queries, SSL connection wraps, redirects tracing,
        # reputation API lookups, and TCP port checks in parallel
        whois_task = self.whois_collector.collect(context)
        ssl_task = self.ssl_collector.collect(context)
        redirect_task = self.redirect_collector.collect(context)
        reputation_task = self.reputation_collector.collect(context)
        ports_task = self.port_scanner.collect(context)

        whois_features, ssl_features, redirect_features, reputation_features, open_ports = await asyncio.gather(
            whois_task, ssl_task, redirect_task, reputation_task, ports_task
        )

        # Merge open ports list to exposure structure
        exposure_features_base.open_ports = open_ports

        # Assemble the domain WebsiteFeatures entity
        features = WebsiteFeatures(
            url=cleaned_url,
            hostname=context.hostname,
            ssl=ssl_features,
            whois=whois_features,
            dns=dns_features,
            headers=header_features,
            redirects=redirect_features,
            url_analytics=url_features,
            reputation=reputation_features,
            exposure=exposure_features_base
        )

        # Calculate scorecard metrics and explainability texts
        score_card = self.scorer.calculate_score(features)
        explanation_report = self.explainer.explain(score_card, features)

        response = RiskAnalysisResponse(
            url=cleaned_url,
            risk_score=score_card.risk_score,
            risk_level=score_card.risk_level,
            explanation=explanation_report.risk_factors,
            recommendations=explanation_report.mitigations
        )

        # Cache compiled result to prevent redundant outgoing queries
        # Expire cache entries in 1 hour (3600 seconds)
        await cache_manager.set(cache_key, response.model_dump(), ttl_seconds=3600)

        return response
