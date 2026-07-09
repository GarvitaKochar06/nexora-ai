import time
import asyncio
from typing import Any, Dict, Optional


class InMemoryCache:
    """Thread-safe, asynchronous in-memory key-value store with TTL expiration."""

    def __init__(self):
        self._store: Dict[str, Dict[str, Any]] = {}
        self._lock = asyncio.Lock()

    async def get(self, key: str) -> Optional[Any]:
        """Retrieves a cached value if it exists and has not expired."""
        async with self._lock:
            record = self._store.get(key)
            if not record:
                return None
            
            if time.time() > record["expires_at"]:
                del self._store[key]
                return None
                
            return record["value"]

    async def set(self, key: str, value: Any, ttl_seconds: int) -> None:
        """Stores a value in the cache with a specified TTL in seconds."""
        async with self._lock:
            self._store[key] = {
                "value": value,
                "expires_at": time.time() + ttl_seconds
            }

    async def delete(self, key: str) -> None:
        """Explicitly deletes a key from the cache."""
        async with self._lock:
            if key in self._store:
                del self._store[key]

    async def clear(self) -> None:
        """Clears all records in the cache store."""
        async with self._lock:
            self._store.clear()


class CacheManager:
    """Orchestrates L1 and L2 caching strategies for the Website Risk Analyzer."""

    def __init__(self):
        self.l1_cache = InMemoryCache()
        # Redis adapter placeholder capability (L2 cache fallback)
        self.has_redis = False
        try:
            import redis
            # Check if redis client can connect (safely caught in case of no redis server)
            self.redis_client = redis.Redis(host='localhost', port=6379, db=0, socket_timeout=1.0)
            self.redis_client.ping()
            self.has_redis = True
        except Exception:
            self.redis_client = None

    async def get(self, key: str) -> Optional[Any]:
        """Looks up a key in L1 first, then L2 (Redis) if available."""
        # Try local L1 in-memory cache first
        val = await self.l1_cache.get(key)
        if val is not None:
            return val

        # Try L2 Redis cache if present
        if self.has_redis and self.redis_client:
            try:
                import json
                raw = self.redis_client.get(key)
                if raw:
                    decoded = json.loads(raw.decode('utf-8'))
                    # Store back to L1 for subsequent rapid lookups
                    await self.l1_cache.set(key, decoded, ttl_seconds=600)
                    return decoded
            except Exception:
                pass  # Gracefully fall back on exceptions
                
        return None

    async def set(self, key: str, value: Any, ttl_seconds: int) -> None:
        """Saves a key-value pair to all active cache layers."""
        # Save to L1 Cache
        await self.l1_cache.set(key, value, ttl_seconds)

        # Save to L2 Redis if active
        if self.has_redis and self.redis_client:
            try:
                import json
                serialized = json.dumps(value)
                self.redis_client.setex(key, ttl_seconds, serialized)
            except Exception:
                pass


# Global singleton instance of cache manager
cache_manager = CacheManager()
