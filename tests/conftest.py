"""What Tor needs to start."""

import pytest
from pytest_homeassistant_app import AppDefaults


@pytest.fixture
def app_defaults() -> AppDefaults:
    """Its ports are only used when the proxies are on."""
    return {"options": {"socks": True, "http_tunnel": True}}
