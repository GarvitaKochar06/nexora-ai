from app.services.risk_analyzer.models import WebsiteFeatures, RiskScoreCard


class RiskScorer:
    """The core scoring engine that evaluates extracted website features to produce risk metrics."""

    def calculate_score(self, features: WebsiteFeatures) -> RiskScoreCard:
        """Processes features to generate a comprehensive risk evaluation.
        
        Args:
            features: Domain model containing the website characteristics.
            
        Returns:
            A RiskScoreCard containing the final score and category level.
        """
        score = 0

        # Protocol check (HTTPS)
        if not features.is_https:
            score += 30

        # SSL certificate checks
        if not features.has_valid_ssl:
            score += 30
        elif features.ssl_expiry_days is not None and features.ssl_expiry_days < 30:
            score += 15

        # Missing security headers checks
        for header in features.missing_security_headers:
            if header == "Strict-Transport-Security":
                score += 10
            elif header == "Content-Security-Policy":
                score += 15
            elif header == "X-Frame-Options":
                score += 10
            elif header == "X-Content-Type-Options":
                score += 10
            elif header == "Referrer-Policy":
                score += 5

        # Clamp risk score between 0 and 100
        clamped_score = min(max(score, 0), 100)
        risk_level = self._map_score_to_level(clamped_score)

        return RiskScoreCard(
            url=features.url,
            risk_score=clamped_score,
            risk_level=risk_level,
            explanation=[],
            recommendations=[]
        )

    def _map_score_to_level(self, score: int) -> str:
        """Determines if the numerical score represents 'Low', 'Medium', or 'High' risk."""
        if score <= 30:
            return "Low"
        if score <= 70:
            return "Medium"
        return "High"
