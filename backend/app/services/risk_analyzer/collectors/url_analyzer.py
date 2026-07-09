import math
from collections import Counter
from typing import List
from urllib.parse import urlparse

from app.services.risk_analyzer.collectors.base import BaseCollector, AnalysisContext
from app.services.risk_analyzer.models import UrlFeatures
from app.services.risk_analyzer.utils.homoglyphs import is_homograph_candidate, get_homoglyph_translation

# Popular domains for typosquatting checks
POPULAR_DOMAINS = [
    "google.com", "youtube.com", "facebook.com", "wikipedia.org", "yahoo.com",
    "amazon.com", "twitter.com", "live.com", "netflix.com", "linkedin.com",
    "paypal.com", "apple.com", "microsoft.com", "github.com", "cloudflare.com",
    "zoom.us", "gmail.com", "instagram.com", "reddit.com"
]

# High-spam top level domains (TLDs)
SPAM_TLDS = {
    "top": 85, "tk": 90, "ml": 80, "ga": 80, "cf": 80, "gq": 80, "fit": 75,
    "work": 70, "click": 70, "zip": 90, "mov": 60, "country": 75, "gdn": 70
}

# Obfuscation keywords in subdomains/paths typically associated with phishing
PHISHING_KEYWORDS = [
    "login", "signin", "verification", "secure", "update", "billing", "account",
    "banking", "support", "service", "portal", "confirm", "recovery", "verify"
]


def calculate_entropy(text: str) -> float:
    """Calculates the Shannon Entropy of a string to detect randomness (DGA)."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
    return round(entropy, 3)


def levenshtein_distance(s1: str, s2: str) -> int:
    """Calculates the Levenshtein edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row

    return previous_row[-1]


class UrlAnalyzer(BaseCollector):
    """Analyzes structural components and strings of the target URL."""

    async def collect(self, context: AnalysisContext) -> UrlFeatures:
        hostname = context.hostname.lower()
        
        # Calculate Shannon Entropy of the hostname
        entropy_val = calculate_entropy(hostname)

        # Homograph attack checks
        homograph_flag = is_homograph_candidate(hostname)
        translation = get_homoglyph_translation(hostname) if homograph_flag else None

        # Typosquatting checks (Levenshtein distance of 1 or 2)
        typo_flag = False
        typo_target = None
        for brand in POPULAR_DOMAINS:
            # Check if domain differs slightly from a popular domain
            # (only compare if they are of similar lengths)
            if abs(len(hostname) - len(brand)) <= 2:
                dist = levenshtein_distance(hostname, brand)
                if 1 <= dist <= 2:
                    typo_flag = True
                    typo_target = brand
                    break

        # TLD spam rating
        parts = hostname.split(".")
        tld = parts[-1] if len(parts) > 1 else ""
        tld_reputation = SPAM_TLDS.get(tld, 0)

        # Suspicious keywords count in URL string
        raw_url_lower = context.url.lower()
        keyword_count = sum(1 for kw in PHISHING_KEYWORDS if kw in raw_url_lower)

        return UrlFeatures(
            entropy=entropy_val,
            is_homograph_candidate=homograph_flag,
            homoglyph_translation=translation,
            is_typosquatting_candidate=typo_flag,
            typosquatting_target=typo_target,
            suspicious_keywords_count=keyword_count,
            tld_reputation_score=tld_reputation,
            tld=tld
        )
