import asyncio
from typing import List

from app.services.risk_analyzer.collectors.base import BaseCollector, AnalysisContext

STANDARD_PORTS = [21, 22, 23, 80, 443, 3306, 8080]


async def probe_port(ip_or_host: str, port: int) -> bool:
    """Attempts to establish a TCP handshake on the specified port.
    
    Returns:
        True if the port is open and accepting connections, False otherwise.
    """
    try:
        # Connect with a strict 1-second timeout
        conn = asyncio.open_connection(ip_or_host, port)
        reader, writer = await asyncio.wait_for(conn, timeout=1.0)
        writer.close()
        await writer.wait_closed()
        return True
    except Exception:
        return False


class PortScanner(BaseCollector):
    """Asynchronous TCP port scanner verifying open administration and service vectors."""

    async def collect(self, context: AnalysisContext) -> List[int]:
        # Determine scanning target (prefer resolved IP, fallback to hostname)
        target = context.resolved_ips[0] if context.resolved_ips else context.hostname
        if not target:
            return []

        # Execute port probing in parallel
        tasks = [probe_port(target, port) for port in STANDARD_PORTS]
        results = await asyncio.gather(*tasks)

        # Filter standard ports returning True (open)
        open_ports = [port for port, is_open in zip(STANDARD_PORTS, results) if is_open]
        return open_ports
