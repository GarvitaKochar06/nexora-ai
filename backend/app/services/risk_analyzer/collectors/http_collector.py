import asyncio
import httpx
from typing import List, Optional

from app.services.risk_analyzer.collectors.base import BaseCollector, AnalysisContext
from app.services.risk_analyzer.models import HeaderFeatures, SystemExposureFeatures


async def check_path_exists(client: httpx.AsyncClient, url: str) -> bool:
    """Helper to check if a specific path returns HTTP 200 OK."""
    try:
        response = await client.head(url, timeout=2.0, follow_redirects=True)
        if response.status_code == 200:
            return True
        # Some servers block HEAD. Fallback to GET with limit
        response = await client.get(url, timeout=2.0, follow_redirects=True)
        return response.status_code == 200
    except Exception:
        return False


class HttpCollector(BaseCollector):
    """Collector evaluating security headers, server footprints, cookies, and file exposures."""

    def __init__(self):
        self.security_headers = [
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy"
        ]

    async def collect(self, context: AnalysisContext) -> tuple[HeaderFeatures, SystemExposureFeatures]:
        url = context.url
        missing_headers: List[str] = []
        insecure_cookies: List[str] = []
        server_fingerprint: Optional[str] = None
        has_csp = False
        has_hsts = False
        has_x_frame = False
        has_x_content = False
        has_referrer = False
        
        has_robots = False
        has_security = False
        
        try:
            async with httpx.AsyncClient(timeout=4.0, follow_redirects=True) as client:
                # 1. Fetch main page and store headers / response in context
                # Explicitly pass follow_redirects to ensure we get headers of the final resolved response
                response = await client.get(url, follow_redirects=True)
                
                # Cache response in shared context for use in redirect or other collectors
                context.shared_data["http_response"] = response
                
                headers_lower = {k.lower(): v for k, v in response.headers.items()}
                
                # Fingerprint check
                server_fingerprint = response.headers.get("Server") or response.headers.get("X-Powered-By")
                
                # Validate security headers
                for header in self.security_headers:
                    h_lower = header.lower()
                    if h_lower in headers_lower:
                        if header == "Content-Security-Policy":
                            has_csp = True
                        elif header == "Strict-Transport-Security":
                            has_hsts = True
                        elif header == "X-Frame-Options":
                            has_x_frame = True
                        elif header == "X-Content-Type-Options":
                            has_x_content = True
                        elif header == "Referrer-Policy":
                            has_referrer = True
                    else:
                        missing_headers.append(header)

                # Cookie checks
                # Extract all Set-Cookie headers
                cookies = response.headers.get_list("Set-Cookie")
                for cookie in cookies:
                    parts = [p.strip().lower() for p in cookie.split(";")]
                    # Isolate name-value string first before parsing cookie name
                    first_part = cookie.split(";")[0]
                    cookie_name = first_part.split("=")[0].strip()
                    
                    cookie_issues = []
                    if "httponly" not in parts:
                        cookie_issues.append("missing HttpOnly")
                    if "secure" not in parts:
                        cookie_issues.append("missing Secure")
                        
                    # Check for SameSite presence and values
                    samesite_present = False
                    samesite_val = None
                    for part in parts:
                        if part.startswith("samesite"):
                            samesite_present = True
                            if "=" in part:
                                samesite_val = part.split("=")[1].strip()
                                
                    if not samesite_present:
                        cookie_issues.append("missing SameSite")
                    elif samesite_val == "none" and "secure" not in parts:
                        cookie_issues.append("SameSite=None without Secure")
                        
                    if cookie_issues:
                        insecure_cookies.append(f"{cookie_name} ({', '.join(cookie_issues)})")

                # 2. Query robots.txt and security.txt in parallel
                base_url = f"{context.scheme}://{context.hostname}"
                robots_url = f"{base_url}/robots.txt"
                sec_url1 = f"{base_url}/.well-known/security.txt"
                sec_url2 = f"{base_url}/security.txt"
                
                tasks = [
                    check_path_exists(client, robots_url),
                    check_path_exists(client, sec_url1),
                    check_path_exists(client, sec_url2)
                ]
                
                robots_exists, sec1_exists, sec2_exists = await asyncio.gather(*tasks)
                has_robots = robots_exists
                has_security = sec1_exists or sec2_exists

        except Exception:
            # If request fails completely, mark all headers as missing
            missing_headers = list(self.security_headers)

        header_features = HeaderFeatures(
            server_fingerprint=server_fingerprint,
            missing_security_headers=missing_headers,
            has_csp=has_csp,
            has_hsts=has_hsts,
            has_x_frame_options=has_x_frame,
            has_x_content_type_options=has_x_content,
            has_referrer_policy=has_referrer,
            insecure_cookies=insecure_cookies
        )
        
        exposure_features = SystemExposureFeatures(
            has_robots_txt=has_robots,
            has_security_txt=has_security
        )
        
        return header_features, exposure_features
