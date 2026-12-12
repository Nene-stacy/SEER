"""Shared test configuration.

Provide safe defaults so the suite can run without a real .env.
These values are test-only and never used outside pytest.
"""

import os

from cryptography.fernet import Fernet

os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault(
    "SECRET_KEY",
    "test-only-secret-key-not-for-production-0123456789",
)
os.environ.setdefault(
    "INTEGRATION_ENCRYPTION_KEY",
    Fernet.generate_key().decode("utf-8"),
)

# Keep the local AI model out of unit tests.
os.environ["AI_ENABLED"] = "false"

# Keep the detection-template pass small and quick: tests scan local servers,
# and the production defaults are paced for real sites.
os.environ.setdefault("SEER_TEMPLATE_RPS", "1000")
os.environ.setdefault("SEER_TEMPLATE_MAX_REQUESTS", "40")
os.environ.setdefault("SEER_TEMPLATE_MAX_SECONDS", "5")

# Keep any active testing a test triggers quick and bounded.
os.environ.setdefault("SEER_ACTIVE_MAX_SECONDS", "20")
os.environ.setdefault("SEER_ACTIVE_MAX_REQUESTS", "500")
os.environ.setdefault("SEER_JS_CRAWL", "false")
# The test servers run on 127.0.0.1, which the SSRF guard blocks by default.
# Tests are effectively a self-hosted internal scan, so opt in; the guard's
# own tests force this back off to prove blocking works.
os.environ.setdefault("SEER_SCAN_ALLOW_PRIVATE", "true")

# The external engines are tested on their own by monkeypatching them
# in. Everywhere else the native path is what is under test, so nmap
# is off by default even on a machine that happens to have it.
os.environ.setdefault("SEER_NMAP_ENABLED", "false")
