import pytest
from app.core.rate_limit import InMemoryRateLimiter

def test_rate_limiter_allows_under_limit():
    limiter = InMemoryRateLimiter(requests_per_minute=5)
    for _ in range(5):
        allowed, remaining, _ = limiter.is_allowed("192.168.1.100")
        assert allowed is True
    
    # 6th request must be rejected
    allowed, remaining, reset_in = limiter.is_allowed("192.168.1.100")
    assert allowed is False
    assert remaining == 0
    assert reset_in > 0

def test_rate_limiter_different_clients_isolated():
    limiter = InMemoryRateLimiter(requests_per_minute=2)
    assert limiter.is_allowed("client-a")[0] is True
    assert limiter.is_allowed("client-a")[0] is True
    assert limiter.is_allowed("client-a")[0] is False

    # client-b is still allowed
    assert limiter.is_allowed("client-b")[0] is True
