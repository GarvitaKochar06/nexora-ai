from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class SslFeatures:
    """Detailed SSL/TLS certificate features."""

    has_ssl: bool = False
    issuer: Optional[str] = None
    ssl_expiry_days: Optional[int] = None
    is_expired: bool = False
    is_self_signed: bool = False
    domain_mismatch: bool = False
    cipher_suite: Optional[str] = None


@dataclass
class WhoisFeatures:
    """WHOIS registry and domain age characteristics."""

    domain_age_days: Optional[int] = None
    creation_date: Optional[str] = None
    updated_date: Optional[str] = None
    expiration_date: Optional[str] = None
    registrar: Optional[str] = None
    is_newly_registered: bool = False


@dataclass
class DnsFeatures:
    """DNS records and routing metrics."""

    dnssec_enabled: bool = False
    has_mx_records: bool = False
    has_spf: bool = False
    has_dkim: bool = False
    has_dmarc: bool = False
    resolved_ips: List[str] = field(default_factory=list)


@dataclass
class HeaderFeatures:
    """HTTP security headers and cookie characteristics."""

    server_fingerprint: Optional[str] = None
    missing_security_headers: List[str] = field(default_factory=list)
    has_csp: bool = False
    has_hsts: bool = False
    has_x_frame_options: bool = False
    has_x_content_type_options: bool = False
    has_referrer_policy: bool = False
    insecure_cookies: List[str] = field(default_factory=list)


@dataclass
class RedirectFeatures:
    """Redirect chain inspection metrics."""

    redirect_count: int = 0
    has_protocol_downgrade: bool = False
    cross_domain_redirects: List[str] = field(default_factory=list)


@dataclass
class UrlFeatures:
    """URL analytics and pattern spoof detection."""

    entropy: float = 0.0
    is_homograph_candidate: bool = False
    homoglyph_translation: Optional[str] = None
    is_typosquatting_candidate: bool = False
    typosquatting_target: Optional[str] = None
    suspicious_keywords_count: int = 0
    tld_reputation_score: int = 0
    tld: str = ""


@dataclass
class ReputationFeatures:
    """IP reputation and threat feed blacklists."""

    is_blacklisted: bool = False
    blacklist_sources: List[str] = field(default_factory=list)
    ip_reputation_score: int = 0
    asn: Optional[str] = None
    isp: Optional[str] = None
    hosting_provider_type: str = "unknown"


@dataclass
class SystemExposureFeatures:
    """Administrative and system footprint exposures."""

    has_robots_txt: bool = False
    has_security_txt: bool = False
    open_ports: List[int] = field(default_factory=list)


@dataclass
class WebsiteFeatures:
    """Unified collection of all extracted website characteristics."""

    url: str
    hostname: str
    ssl: SslFeatures = field(default_factory=SslFeatures)
    whois: WhoisFeatures = field(default_factory=WhoisFeatures)
    dns: DnsFeatures = field(default_factory=DnsFeatures)
    headers: HeaderFeatures = field(default_factory=HeaderFeatures)
    redirects: RedirectFeatures = field(default_factory=RedirectFeatures)
    url_analytics: UrlFeatures = field(default_factory=UrlFeatures)
    reputation: ReputationFeatures = field(default_factory=ReputationFeatures)
    exposure: SystemExposureFeatures = field(default_factory=SystemExposureFeatures)


@dataclass
class RiskScoreCard:
    """Final calculated score card."""

    url: str
    risk_score: int
    risk_level: str
    explanation: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


@dataclass
class RiskExplanation:
    """Domain explainability details."""

    summary: str
    risk_factors: List[str]
    mitigations: List[str]
