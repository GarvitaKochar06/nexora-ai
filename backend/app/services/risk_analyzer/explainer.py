from typing import List
from app.services.risk_analyzer.models import WebsiteFeatures, RiskScoreCard, RiskExplanation


class RiskExplainer:
    """Translates website features and risk scorecards into human-readable explanations and recommendations."""

    def explain(self, score_card: RiskScoreCard, features: WebsiteFeatures) -> RiskExplanation:
        """Translates risk assessment factors and scores into text-based explanations and recommendations.
        
        Args:
            score_card: Calculated score and level.
            features: Extracted features to evaluate.
            
        Returns:
            A RiskExplanation model detailing the summary, risk factors, and mitigations.
        """
        explanations: List[str] = []
        recommendations: List[str] = []

        # HTTPS Evaluation
        if features.is_https:
            explanations.append("The website successfully uses the HTTPS secure communication protocol.")
        else:
            explanations.append("The website uses unencrypted HTTP protocol, exposing users to eavesdropping and data tampering.")
            recommendations.append("Redirect all HTTP traffic to HTTPS to ensure encrypted communication.")

        # SSL Evaluation
        if features.has_valid_ssl:
            explanations.append("A valid SSL/TLS certificate was successfully detected.")
            if features.ssl_expiry_days is not None and features.ssl_expiry_days < 30:
                explanations.append(f"The SSL/TLS certificate is expiring soon in {features.ssl_expiry_days} days.")
                recommendations.append("Renew the website's SSL/TLS certificate before it expires.")
        else:
            explanations.append("The website lacks a valid or active SSL/TLS certificate, meaning client connections are insecure.")
            recommendations.append("Obtain and install a valid SSL/TLS certificate for your domain (e.g., via Let's Encrypt).")

        # Security Headers Evaluation
        for header in features.missing_security_headers:
            if header == "Content-Security-Policy":
                explanations.append("Missing Content-Security-Policy (CSP) header, which increases vulnerability to Cross-Site Scripting (XSS) attacks.")
                recommendations.append("Configure a strict Content-Security-Policy (CSP) header to whitelist trusted content sources.")
            elif header == "Strict-Transport-Security":
                explanations.append("Missing Strict-Transport-Security (HSTS) header, allowing potential SSL/TLS protocol downgrade attacks.")
                recommendations.append("Add the Strict-Transport-Security (HSTS) header to force clients to use secure connections.")
            elif header == "X-Frame-Options":
                explanations.append("Missing X-Frame-Options header, which exposes the site to clickjacking attacks.")
                recommendations.append("Configure the X-Frame-Options header to 'DENY' or 'SAMEORIGIN' to prevent malicious embedding.")
            elif header == "X-Content-Type-Options":
                explanations.append("Missing X-Content-Type-Options header, which allows browsers to MIME-sniff responses away from the declared Content-Type.")
                recommendations.append("Set the X-Content-Type-Options header to 'nosniff'.")
            elif header == "Referrer-Policy":
                explanations.append("Missing Referrer-Policy header, risking data leakage of referral paths to external sites.")
                recommendations.append("Implement a Referrer-Policy header such as 'no-referrer-when-downgrade' or 'strict-origin-when-cross-origin'.")

        summary = f"Website security risk is evaluated as {score_card.risk_level} with a score of {score_card.risk_score}/100."

        return RiskExplanation(
            summary=summary,
            risk_factors=explanations,
            mitigations=recommendations
        )
