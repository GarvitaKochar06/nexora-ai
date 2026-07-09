from typing import List
from app.services.risk_analyzer.models import WebsiteFeatures, RiskScoreCard, RiskExplanation


class RiskExplainer:
    """Translates multi-dimensional risk scores and features into natural language feedback."""

    def explain(self, score_card: RiskScoreCard, features: WebsiteFeatures) -> RiskExplanation:
        risk_factors: List[str] = []
        mitigations: List[str] = []

        # 1. Identity & URL trust evaluation
        if features.url_analytics.is_homograph_candidate:
            t = features.url_analytics.homoglyph_translation
            risk_factors.append(f"CRITICAL: Visual spoofing detected (IDN Homograph candidate). Decodes to: {t}")
            mitigations.append("Ensure the URL is from the expected brand and do not input passwords or financial data.")
        
        if features.url_analytics.is_typosquatting_candidate:
            target = features.url_analytics.typosquatting_target
            risk_factors.append(f"WARNING: Potential typosquatting brand spoofing detected, mimicking popular domain '{target}'.")
            mitigations.append("Double check spelling of the domain and confirm you intended to visit this brand.")
            
        if features.url_analytics.entropy > 4.2:
            risk_factors.append(f"INFO: High character entropy detected ({features.url_analytics.entropy}), typical of auto-generated DGA domains.")
            
        if features.url_analytics.tld_reputation_score > 50:
            risk_factors.append(f"WARNING: The TLD '.{features.url_analytics.tld}' has a high volume of abuse and spam registry activity.")
            mitigations.append("Exercise extreme caution when downloading files or clicking links on domains with low-reputation TLDs.")
            
        if features.url_analytics.suspicious_keywords_count > 0:
            risk_factors.append(f"WARNING: Obfuscated or phishing keywords ({features.url_analytics.suspicious_keywords_count}) found in the domain name/path.")
            mitigations.append("Avoid logging in or providing personal details if this page is a login form.")

        # 2. SSL/TLS evaluation
        if not features.ssl.has_ssl:
            risk_factors.append("CRITICAL: The site does not support HTTPS/SSL, leaving traffic open to snooping.")
            mitigations.append("Deploy a valid SSL/TLS certificate (e.g. through Let's Encrypt) and force HTTPS redirects.")
        else:
            if features.ssl.is_expired:
                risk_factors.append("CRITICAL: The SSL/TLS certificate is expired.")
                mitigations.append("Renew and update the domain's certificate immediately.")
            if features.ssl.domain_mismatch:
                risk_factors.append("CRITICAL: Certificate name mismatch. Hostname does not match certificate SAN/CN.")
                mitigations.append("Ensure the SSL certificate binds to the correct domain names.")
            if features.ssl.is_self_signed:
                risk_factors.append("WARNING: The SSL certificate is self-signed (untrusted root authority).")
                mitigations.append("Replace self-signed certificates with ones issued by a trusted public CA.")
            if features.ssl.ssl_expiry_days is not None:
                if features.ssl.ssl_expiry_days < 7:
                    risk_factors.append(f"CRITICAL: SSL certificate expires in {features.ssl.ssl_expiry_days} days.")
                    mitigations.append("Renew the SSL certificate immediately to prevent site disruption.")
                elif features.ssl.ssl_expiry_days < 30:
                    risk_factors.append(f"WARNING: SSL certificate expires in {features.ssl.ssl_expiry_days} days.")
                    mitigations.append("Schedule certificate renewal within the next 2 weeks.")

        # 3. Reputation & Blacklist evaluation
        if features.reputation.is_blacklisted:
            sources = ", ".join(features.reputation.blacklist_sources)
            risk_factors.append(f"CRITICAL: Host is flagged on open blacklists ({sources}) as active malware/phishing.")
            mitigations.append("Avoid browsing this site or interacting with its contents.")
            
        if features.reputation.hosting_provider_type == "datacenter":
            risk_factors.append("INFO: Hosted on public cloud/datacenter IP space rather than standard residential network.")

        # 4. HTTP Headers & Cookies evaluation
        for header in features.headers.missing_security_headers:
            if header == "Content-Security-Policy":
                risk_factors.append("WARNING: Missing Content-Security-Policy (CSP) header.")
                mitigations.append("Configure a CSP header to prevent unauthorized script injections (XSS).")
            elif header == "Strict-Transport-Security":
                risk_factors.append("WARNING: Missing Strict-Transport-Security (HSTS) header.")
                mitigations.append("Add the HSTS header to ensure all browser sessions default to HTTPS.")
            elif header == "X-Frame-Options":
                risk_factors.append("WARNING: Missing X-Frame-Options header.")
                mitigations.append("Add X-Frame-Options ('SAMEORIGIN' or 'DENY') to block clickjacking attacks.")
            elif header == "X-Content-Type-Options":
                risk_factors.append("WARNING: Missing X-Content-Type-Options header.")
                mitigations.append("Add X-Content-Type-Options: nosniff header to prevent MIME sniffing vulnerabilities.")
            elif header == "Referrer-Policy":
                risk_factors.append("INFO: Missing Referrer-Policy header.")
                mitigations.append("Implement a Referrer-Policy to prevent path leakages on outbound links.")

        for cookie_err in features.headers.insecure_cookies:
            risk_factors.append(f"WARNING: Insecure cookie settings detected on: {cookie_err}")
            mitigations.append("Ensure all session cookies set the 'Secure', 'HttpOnly', and 'SameSite=Lax/Strict' flags.")

        # 5. DNS record validation
        if not features.dns.has_spf:
            risk_factors.append("WARNING: DNS zone lacks an SPF authentication record, exposing domain to email spoofing.")
            mitigations.append("Publish a TXT record with SPF validation policies ('v=spf1 ...').")
            
        if not features.dns.has_dmarc:
            risk_factors.append("WARNING: DNS zone lacks a DMARC policy record.")
            mitigations.append("Add a _dmarc TXT record to enforce email validation policies ('v=DMARC1; p=none...').")
            
        if not features.dns.dnssec_enabled:
            risk_factors.append("INFO: DNSSEC is disabled for this domain name.")
            mitigations.append("Enable DNSSEC at your registrar and DNS host to prevent DNS spoofing/cache poisoning.")

        # 6. Port scanning & exposure
        for port in features.exposure.open_ports:
            if port == 21:
                risk_factors.append("CRITICAL: Exposed FTP administration control service (port 21).")
                mitigations.append("Close public FTP access and transition files securely over SSH/SFTP.")
            elif port == 23:
                risk_factors.append("CRITICAL: Unencrypted Telnet administration service exposed (port 23).")
                mitigations.append("Disable Telnet immediately and utilize secure SSH shell access.")
            elif port == 22:
                risk_factors.append("WARNING: Public SSH console access port is open (port 22).")
                mitigations.append("Apply IP whitelisting or restrict access key-only controls for SSH consoles.")
            elif port == 3306:
                risk_factors.append("CRITICAL: Direct database access interface exposed publicly (port 3306).")
                mitigations.append("Block database access ports from open WAN interfaces; connect via secure VPN tunnels.")

        if features.headers.server_fingerprint:
            risk_factors.append(f"WARNING: Web server software identity or version banner exposed in headers: '{features.headers.server_fingerprint}'.")
            mitigations.append("Configure the web server or reverse proxy to suppress the 'Server' and 'X-Powered-By' response headers (e.g. server_tokens off in Nginx).")

        if not features.exposure.has_security_txt:
            risk_factors.append("INFO: Missing standard security.txt contact declaration file.")
            mitigations.append("Publish a security.txt file under /.well-known/ to allow whitehat disclosure reporting.")

        # Remove duplicate recommendations while preserving insertion order
        unique_mitigations: List[str] = []
        for mit in mitigations:
            if mit not in unique_mitigations:
                unique_mitigations.append(mit)
        mitigations = unique_mitigations

        summary = f"Aggregated security risk score is {score_card.risk_score}/100, which evaluates as {score_card.risk_level} risk."

        return RiskExplanation(
            summary=summary,
            risk_factors=risk_factors,
            mitigations=mitigations
        )
