"""Zero-egress policy enforcement, redirect/proxy blocking, and env scrubbing.

Stdlib only. Designed to fail closed on any ambiguous or unapproved target.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Iterable, Mapping


class EgressPolicyError(RuntimeError):
    """Raised when a target, redirect, or runtime violates egress policy."""


@dataclass(frozen=True)
class ValidatedTarget:
    raw_url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...]
    is_loopback: bool
    mode: str  # "loopback-only" or "explicit-allowlist"


_ALLOWED_SCHEMES = frozenset({"http", "https"})
_SAFE_ENV_KEYS_POSIX = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TMP",
    "TEMP",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
)
_SAFE_ENV_KEYS_WINDOWS = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TMP",
    "TEMP",
    "USERPROFILE",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
)


def _canonical_allowlist(allow_hosts: Iterable[str] | None) -> frozenset[tuple[str, int]]:
    """Parse explicit host:port allowlist entries; reject wildcards."""
    parsed: set[tuple[str, int]] = set()
    if not allow_hosts:
        return frozenset()
    for raw in allow_hosts:
        entry = raw.strip().lower()
        if not entry:
            continue
        if "*" in entry or "?" in entry:
            raise EgressPolicyError(f"Wildcard allowlist entry rejected: {raw!r}")
        if entry.startswith("["):
            # IPv6 literal: [::1]:8080
            if "]:" not in entry:
                raise EgressPolicyError(
                    f"Allowlist entry must be explicit host:port: {raw!r}"
                )
            host_part, port_part = entry[1:].split("]:", 1)
        else:
            if ":" not in entry:
                raise EgressPolicyError(
                    f"Allowlist entry must be explicit host:port: {raw!r}"
                )
            host_part, port_part = entry.rsplit(":", 1)
        if not host_part:
            raise EgressPolicyError(f"Empty host in allowlist entry: {raw!r}")
        try:
            port = int(port_part)
        except ValueError as exc:
            raise EgressPolicyError(f"Invalid port in allowlist entry: {raw!r}") from exc
        if not (1 <= port <= 65535):
            raise EgressPolicyError(f"Port out of range in allowlist entry: {raw!r}")
        parsed.add((_canonicalize_ip_or_host(host_part), port))
    return frozenset(parsed)


def _try_parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse canonical and obfuscated numeric IPv4/IPv6 forms."""
    cleaned = host.strip().strip("[]").lower()
    if not cleaned:
        return None
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    # Catch hex/octal/integer IPv4 aliases such as 0x7f000001, 2130706433, 0177.0.0.1
    try:
        packed = socket.inet_aton(cleaned)
        return ipaddress.IPv4Address(packed)
    except OSError:
        return None


def _canonicalize_ip_or_host(host: str) -> str:
    ip = _try_parse_ip(host)
    if ip is not None:
        return str(ip)
    return host.strip().lower().rstrip(".")


def _is_loopback_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if ip.is_loopback:
        return True
    # Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return False


def _resolve_host_ips(hostname: str, port: int) -> tuple[str, ...]:
    ip = _try_parse_ip(hostname)
    if ip is not None:
        return (str(ip),)
    if hostname == "localhost":
        return ("127.0.0.1", "::1")
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise EgressPolicyError(f"Failed to resolve target host {hostname!r}: {exc}") from exc
    ips = sorted({str(info[4][0]).split("%", 1)[0] for info in infos})
    if not ips:
        raise EgressPolicyError(f"No IP addresses resolved for target host {hostname!r}")
    return tuple(ips)


def parse_and_validate_target(
    url: str,
    allow_hosts: Iterable[str] | None = None,
    *,
    resolve_dns: bool = True,
) -> ValidatedTarget:
    """Validate a target URL against loopback-only or explicit host:port allowlist."""
    if not isinstance(url, str) or not url.strip():
        raise EgressPolicyError("Target URL must be a non-empty string")
    if any(ch in url for ch in ("\r", "\n", "\x00")):
        raise EgressPolicyError("Target URL contains forbidden control characters")

    parsed = urllib.parse.urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise EgressPolicyError(f"Unsupported scheme {scheme!r}; only http/https allowed")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise EgressPolicyError(
            "URL userinfo (user:pass@host) is forbidden to prevent host confusion"
        )
    if not parsed.hostname:
        raise EgressPolicyError(f"Missing hostname in URL: {url!r}")

    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    if not (1 <= port <= 65535):
        raise EgressPolicyError(f"Port out of range: {port}")

    raw_host = parsed.hostname
    canonical_host = _canonicalize_ip_or_host(raw_host)

    # Check numeric/literal IP obfuscations early even when resolve_dns=False
    allowlist = _canonical_allowlist(allow_hosts)
    ip_obj = _try_parse_ip(raw_host)
    if ip_obj is not None:
        resolved_ips = (str(ip_obj),)
    elif canonical_host == "localhost":
        resolved_ips = ("127.0.0.1", "::1")
    else:
        # Fail closed BEFORE any DNS lookup if hostname:port is not explicitly allowlisted
        if (canonical_host, port) not in allowlist:
            raise EgressPolicyError(
                f"Target {canonical_host}:{port} blocked by egress policy before DNS lookup. "
                f"Pass --allow-host {canonical_host}:{port} to permit explicitly."
            )
        resolved_ips = _resolve_host_ips(canonical_host, port) if resolve_dns else ()

    all_loopback = bool(resolved_ips) and all(_is_loopback_ip(ip) for ip in resolved_ips)
    is_literal_loopback = (ip_obj is not None and all_loopback) or canonical_host == "localhost"

    if is_literal_loopback and all_loopback:
        return ValidatedTarget(
            raw_url=url.strip(),
            scheme=scheme,
            hostname=canonical_host,
            port=port,
            resolved_ips=resolved_ips,
            is_loopback=True,
            mode="loopback-only",
        )

    # Reject non-literal hostnames resolving to loopback/private/link-local/metadata/reserved IPs
    for ip_str in resolved_ips:
        ip_val = _try_parse_ip(ip_str)
        if ip_val is not None:
            if isinstance(ip_val, ipaddress.IPv6Address) and ip_val.ipv4_mapped is not None:
                ip_val = ip_val.ipv4_mapped
            if (
                ip_val.is_loopback
                or ip_val.is_link_local
                or ip_val.is_private
                or ip_val.is_unspecified
                or ip_val.is_multicast
                or ip_val.is_reserved
            ):
                raise EgressPolicyError(
                    f"Target {canonical_host}:{port} resolved to disallowed internal/metadata IP {ip_str}"
                )

    # Non-loopback target requires explicit host:port match
    allowed = (canonical_host, port) in allowlist
    if not allowed and resolved_ips:
        allowed = all((ip, port) in allowlist for ip in resolved_ips)
    if not allowed:
        raise EgressPolicyError(
            f"Target {canonical_host}:{port} blocked by egress policy "
            f"(resolved={list(resolved_ips) or 'unresolved'}). "
            f"Pass --allow-host {canonical_host}:{port} to permit explicitly."
        )

    return ValidatedTarget(
        raw_url=url.strip(),
        scheme=scheme,
        hostname=canonical_host,
        port=port,
        resolved_ips=resolved_ips,
        is_loopback=False,
        mode="explicit-allowlist",
    )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on any HTTP 3xx redirect."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise EgressPolicyError(
            f"HTTP redirect ({code}) blocked by egress policy: {newurl!r}"
        )


def build_no_redirect_opener() -> urllib.request.OpenerDirector:
    """Create a urllib opener that ignores proxy env vars and blocks redirects."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
    )


def scrub_subprocess_env(
    source_env: Mapping[str, str] | None = None,
    extra_allow: Iterable[str] | None = None,
) -> dict[str, str]:
    """Return a minimal allowlisted environment dict for child subprocesses."""
    env = os.environ if source_env is None else source_env
    base_keys = _SAFE_ENV_KEYS_WINDOWS if os.name == "nt" else _SAFE_ENV_KEYS_POSIX
    allowed = {k.upper() for k in base_keys}
    if extra_allow:
        allowed.update(k.upper() for k in extra_allow)
    scrubbed: dict[str, str] = {}
    for key, value in env.items():
        if key.upper() in allowed:
            scrubbed[key] = value
    return scrubbed


def enforce_offline_judge_env(
    backend: str,
    *,
    judge_url: str | None = None,
    model_path: str | None = None,
    allow_hosts: Iterable[str] | None = None,
    env: Mapping[str, str] | None = None,
    resolve_dns: bool = True,
) -> dict[str, str]:
    """Verify strict offline invariants before invoking an optional local judge."""
    active_env = os.environ if env is None else env
    backend_norm = backend.strip().lower()
    if backend_norm == "ollama":
        if not judge_url:
            raise EgressPolicyError("Ollama judge requires explicit --judge-url")
        validated = parse_and_validate_target(
            judge_url, allow_hosts=allow_hosts, resolve_dns=resolve_dns
        )
        return {
            "backend": "ollama",
            "judge_url": validated.raw_url,
            "mode": validated.mode,
        }
    if backend_norm == "hf_local":
        if active_env.get("HF_HUB_OFFLINE") != "1":
            raise EgressPolicyError(
                "Hugging Face local judge requires HF_HUB_OFFLINE=1"
            )
        if active_env.get("TRANSFORMERS_OFFLINE") != "1":
            raise EgressPolicyError(
                "Hugging Face local judge requires TRANSFORMERS_OFFLINE=1"
            )
        if not model_path or not os.path.isdir(model_path):
            raise EgressPolicyError(
                f"Hugging Face local judge requires an existing local model directory: {model_path!r}"
            )
        return {
            "backend": "hf_local",
            "model_path": os.path.abspath(model_path),
            "mode": "local-offline-dir",
        }
    raise EgressPolicyError(f"Unsupported local judge backend: {backend!r}")
