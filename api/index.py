"""Production ASGI entry point for the same-origin WebKnit site."""
import os

os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["OMP_NUM_THREADS"] = "1"
os.environ.setdefault("TLDEXTRACT_CACHE", "/tmp/webknit-tld")

from backend.app.core.config import Settings
from backend.app.main import create_app

domain = "webknit.vercel.app"
hosts = {domain, "localhost", "127.0.0.1", "testserver"}
hosts.update(os.environ[key] for key in ("VERCEL_URL", "VERCEL_BRANCH_URL") if os.getenv(key))
app = create_app(Settings(
    env="production",
    allowed_hosts=sorted(hosts),
    cors_origins=[f"https://{domain}"],
    enable_domain_lookups=True,
    enable_active_checks=True,
    enable_html_inspection=True,
    threat_intel_enabled=True,
    cloudflare_security_enabled=True,
))
