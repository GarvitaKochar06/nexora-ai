from urllib.parse import urlparse
from typing import Any, Dict, List


class AnalysisContext:
    """Shared execution context containing URL metadata and intermediate resolved values."""

    def __init__(self, url: str):
        self.url: str = url
        self.parsed = urlparse(url)
        self.hostname: str = self.parsed.hostname or ""
        self.scheme: str = self.parsed.scheme.lower()
        self.resolved_ips: List[str] = []
        # Store shared state (e.g., HTTP response, DNS records) to avoid redundant requests
        self.shared_data: Dict[str, Any] = {}


class BaseCollector:
    """Abstract Base Class representing a data collector in the Risk Analyzer pipeline."""

    async def collect(self, context: AnalysisContext) -> Any:
        """Asynchronously extracts features from the target hostname/URL.
        
        Must be implemented by concrete collector subclasses.
        """
        raise NotImplementedError("Subclasses must implement the collect method.")
