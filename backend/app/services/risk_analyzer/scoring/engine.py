from app.services.risk_analyzer.models import WebsiteFeatures, RiskScoreCard
from app.services.risk_analyzer.scoring import weights


class RiskScoringEngine:
    """The core risk calculator that computes individual category risks and aggregates them."""

    def calculate_score(self, features: WebsiteFeatures) -> RiskScoreCard:
        # 1. Identity Score (URL patterns)
        identity_score = 0
        if features.url_analytics.is_homograph_candidate:
            identity_score += weights.PENALTY_HOMOGRAPH
        if features.url_analytics.is_typosquatting_candidate:
            identity_score += weights.PENALTY_TYPOSQUATTING
        if features.url_analytics.entropy > 4.2:
            identity_score += weights.PENALTY_HIGH_ENTROPY
        
        # Keyword penalty capped
        kw_penalty = features.url_analytics.suspicious_keywords_count * weights.PENALTY_SUSPICIOUS_KEYWORD
        identity_score += min(kw_penalty, 45)
        
        # TLD penalty
        identity_score += features.url_analytics.tld_reputation_score
        identity_score = min(max(identity_score, 0), 100)

        # 2. SSL/TLS Score
        ssl_score = 0
        if not features.ssl.has_ssl:
            ssl_score += weights.PENALTY_NO_SSL
        else:
            if features.ssl.is_expired:
                ssl_score += weights.PENALTY_EXPIRED_SSL
            if features.ssl.domain_mismatch:
                ssl_score += weights.PENALTY_DOMAIN_MISMATCH
            if features.ssl.is_self_signed:
                ssl_score += weights.PENALTY_SELF_SIGNED
                
            # Expiry days warnings
            if features.ssl.ssl_expiry_days is not None:
                if features.ssl.ssl_expiry_days < 7:
                    ssl_score += weights.PENALTY_SSL_EXPIRING_IMMEDIATE
                elif features.ssl.ssl_expiry_days < 30:
                    ssl_score += weights.PENALTY_SSL_EXPIRING_SOON
                    
        ssl_score = min(max(ssl_score, 0), 100)

        # 3. Reputation Score
        rep_score = 0
        if features.reputation.is_blacklisted:
            rep_score += weights.PENALTY_BLACKLISTED
        rep_score += features.reputation.ip_reputation_score
        rep_score = min(max(rep_score, 0), 100)

        # 4. HTTP Headers & Cookie Security Score
        headers_score = 0
        if not features.headers.has_csp:
            headers_score += weights.PENALTY_MISSING_CSP
        if not features.headers.has_hsts:
            headers_score += weights.PENALTY_MISSING_HSTS
        if not features.headers.has_x_frame_options:
            headers_score += weights.PENALTY_MISSING_X_FRAME
        if not features.headers.has_x_content_type_options:
            headers_score += weights.PENALTY_MISSING_X_CONTENT
        if not features.headers.has_referrer_policy:
            headers_score += weights.PENALTY_MISSING_REFERRER
            
        cookie_penalty = len(features.headers.insecure_cookies) * weights.PENALTY_INSECURE_COOKIE
        headers_score += min(cookie_penalty, 30)
        headers_score = min(max(headers_score, 0), 100)

        # 5. DNS Records Score
        dns_score = 0
        if not features.dns.has_spf:
            dns_score += weights.PENALTY_MISSING_SPF
        if not features.dns.has_dmarc:
            dns_score += weights.PENALTY_MISSING_DMARC
        if not features.dns.has_dkim:
            dns_score += weights.PENALTY_MISSING_DKIM
        if not features.dns.dnssec_enabled:
            dns_score += weights.PENALTY_DNSSEC_DISABLED
        if not features.dns.has_mx_records:
            dns_score += weights.PENALTY_NO_MX_RECORDS
        dns_score = min(max(dns_score, 0), 100)

        # 6. System Exposure Score
        exp_score = 0
        for port in features.exposure.open_ports:
            if port == 21:
                exp_score += weights.PENALTY_PORT_FTP
            elif port == 22:
                exp_score += weights.PENALTY_PORT_SSH
            elif port == 23:
                exp_score += weights.PENALTY_PORT_TELNET
            elif port == 3306:
                exp_score += weights.PENALTY_PORT_DATABASE
                
        if features.headers.server_fingerprint:
            exp_score += weights.PENALTY_SERVER_BANNER
        if not features.exposure.has_security_txt:
            exp_score += weights.PENALTY_NO_SECURITY_TXT
            
        exp_score = min(max(exp_score, 0), 100)

        # Aggregate weighted score
        aggregated_score = (
            identity_score * weights.WEIGHT_IDENTITY +
            ssl_score * weights.WEIGHT_SSL +
            rep_score * weights.WEIGHT_REPUTATION +
            headers_score * weights.WEIGHT_HEADERS +
            dns_score * weights.WEIGHT_DNS +
            exp_score * weights.WEIGHT_EXPOSURE
        )
        
        final_score = int(round(aggregated_score))

        # Apply Critical Floor overrides
        # 1. Blacklisted on feeds -> Override to Critical (95+)
        if features.reputation.is_blacklisted:
            final_score = max(final_score, 95)
        # 2. Homograph attack spoofing brand hostname -> Override to High Risk (90+)
        if features.url_analytics.is_homograph_candidate:
            final_score = max(final_score, 90)
        # 3. Phishing Indicators: No SSL + Phishing Keywords in URL -> Floor to High Risk (85+)
        if not features.ssl.has_ssl and features.url_analytics.suspicious_keywords_count >= 2:
            final_score = max(final_score, 85)

        # Determine level
        if final_score <= 30:
            level = "Low"
        elif final_score <= 70:
            level = "Medium"
        else:
            level = "High"

        return RiskScoreCard(
            url=features.url,
            risk_score=final_score,
            risk_level=level,
            explanation=[],
            recommendations=[]
        )
