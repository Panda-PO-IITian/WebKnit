"""Consent-gated hostname reputation via Cloudflare's security DNS resolver."""
import json
import time
from datetime import UTC, datetime
from ipaddress import IPv4Address, ip_address
from urllib.parse import urlencode, urlsplit

import idna

from backend.app.security.safe_http_client import SafeHTTPClient
from backend.app.services.live_security.timeout_policy import LiveCheckLimits
from .base import ThreatIntelProviderAdapter
from .schemas import ProviderLookupStatus as Status, ThreatIntelProviderRecord, ThreatMatchScope


class CloudflareSecurityAdapter(ThreatIntelProviderAdapter):
    provider_id = "cloudflare_security"
    provider_name = "Cloudflare Security DNS"
    is_enabled = True
    missing_credentials = False

    def __init__(self, client: SafeHTTPClient, limits: LiveCheckLimits):
        self.client = client
        self.limits = limits

    def lookup_url(self, target_url: str) -> ThreatIntelProviderRecord:
        started = time.monotonic()

        def result(status: Status, error: str | None = None):
            return ThreatIntelProviderRecord(
                provider_id=self.provider_id, provider_name=self.provider_name,
                provider_type="hostname_reputation", lookup_scope=ThreatMatchScope.HOSTNAME,
                status=status, checked_at_utc=datetime.now(UTC).isoformat(),
                latency_ms=round((time.monotonic() - started) * 1000, 2),
                cache_ttl_seconds=60, error_message=error,
                limitations=["DNS filtering covers only the hostname. A normal answer cannot establish page safety."],
            )

        try:
            host = (urlsplit(target_url).hostname or "").rstrip(".")
            try:
                ip_address(host)
            except ValueError:
                pass
            else:
                return result(Status.UNSUPPORTED_LOOKUP, "This check requires a domain name.")
            name = idna.encode(host, uts46=True).decode("ascii").lower()
            if "." not in name or name.endswith((".local", ".internal", ".localhost", ".invalid", ".test", ".home.arpa")):
                return result(Status.UNSUPPORTED_LOOKUP, "This check requires a public hostname.")
            query = urlencode({"name": name, "type": "A"})
            response = self.client.fetch_single_url(
                "https://security.cloudflare-dns.com/dns-query?" + query,
                headers={"Accept": "application/dns-json"}, require_https=True,
                timeout=self.limits.threat_intel_timeout_seconds,
                max_wire_bytes=65536, max_decompressed_bytes=65536,
            )
            if response.status_code == 429:
                return result(Status.RATE_LIMITED, "Cloudflare rate limit reached.")
            if response.status_code != 200:
                return result(Status.UNAVAILABLE, "The security resolver did not answer.")
            doc = json.loads(response.body)
            if doc.get("Status") != 0 or doc.get("TC"):
                return result(Status.UNAVAILABLE, "No complete DNS answer for this hostname.")
            answers = [IPv4Address(a["data"]) for a in doc.get("Answer", []) if a.get("type") == 1]
            if any(a.is_unspecified for a in answers):
                # A domain can publish 0.0.0.0 itself. Never infer confirmed phishing.
                return result(Status.UNVERIFIED_MATCH)
            if not answers or not all(a.is_global for a in answers):
                return result(Status.UNAVAILABLE, "No public IPv4 answer to assess.")
            return result(Status.NO_MATCH)
        except Exception as exc:
            status = Status.TIMEOUT if "timeout" in type(exc).__name__.lower() else Status.ERROR
            return result(status, "Could not obtain a usable security DNS response.")
