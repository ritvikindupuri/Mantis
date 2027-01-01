"""Domain ownership verification (DNS TXT / HTTP well-known) and optional target allowlist."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

import httpx

TOKEN_PREFIX = "mantis-verify="
WELL_KNOWN_PATH = "/.well-known/mantis-verify.txt"
DNS_LABEL = "_mantis-verify"
DEFAULT_STATE_DIR = Path.home() / ".mantis"
DEFAULT_SECRET_FILE = DEFAULT_STATE_DIR / "verify_secret"
DEFAULT_ALLOWLIST_FILE = DEFAULT_STATE_DIR / "allowlist.txt"

DOH_ENDPOINTS = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)


@dataclass
class VerificationResult:
    verified: bool
    method: str | None  # "dns_txt" | "http_well_known" | None
    host: str
    token_hint: str
    detail: str


def normalize_host(target: str) -> str:
    """Extract lowercase hostname from a URL or bare host string."""
    raw = target.strip()
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    return host


def target_scheme(target: str) -> str:
    """Return 'http' or 'https' for the well-known URL check (defaulting to https)."""
    raw = target.strip()
    if "://" in raw:
        scheme = urlparse(raw).scheme.lower()
        if scheme in {"http", "https"}:
            return scheme
    return "https"


def normalize_token(token: str) -> str:
    """Strip optional 'mantis-verify=' prefix and whitespace."""
    t = token.strip()
    if t.lower().startswith(TOKEN_PREFIX):
        return t[len(TOKEN_PREFIX):].strip()
    return t


def format_txt_value(token: str) -> str:
    """Format a token as the expected TXT / well-known file record value."""
    return f"{TOKEN_PREFIX}{normalize_token(token)}"


def token_hint(token: str) -> str:
    """Return a short non-sensitive preview of a token for logs and event metadata."""
    clean = normalize_token(token)
    if len(clean) <= 8:
        return clean
    return f"{clean[:4]}...{clean[-4:]}"


def get_or_create_verify_secret(secret_file: Path | None = None) -> str:
    """Load or create a per-operator HMAC secret used to derive per-host verification tokens."""
    env_secret = os.environ.get("MANTIS_VERIFY_SECRET", "").strip()
    if env_secret:
        return env_secret
    path = secret_file or Path(os.environ.get("MANTIS_VERIFY_SECRET_FILE", str(DEFAULT_SECRET_FILE)))
    if path.exists():
        stored = path.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    path.parent.mkdir(parents=True, exist_ok=True)
    generated = secrets.token_hex(32)
    path.write_text(generated, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return generated


def expected_token_for_host(host: str, explicit_token: str | None = None, secret_file: Path | None = None) -> str:
    """Resolve the verification token for a host from override, env, or derived HMAC."""
    if explicit_token and explicit_token.strip():
        return normalize_token(explicit_token)
    env_token = os.environ.get("MANTIS_VERIFY_TOKEN", "").strip()
    if env_token:
        return normalize_token(env_token)
    secret = get_or_create_verify_secret(secret_file=secret_file)
    digest = hmac.new(secret.encode("utf-8"), host.lower().rstrip(".").encode("utf-8"), hashlib.sha256).hexdigest()
    return digest[:24]


def _unquote_txt_record(raw: str) -> str:
    """Normalize TXT record strings (handles quoted multi-chunk DNS responses)."""
    s = raw.strip()
    if '"' in s:
        chunks = re.findall(r'"((?:[^"\\]|\\.)*)"', s)
        if chunks:
            return "".join(chunks).replace('\\"', '"').strip()
    return s.strip('"').strip()


def _matches_token(candidate: str, expected: str) -> bool:
    clean_candidate = _unquote_txt_record(candidate)
    if clean_candidate.lower().startswith(TOKEN_PREFIX):
        value = clean_candidate[len(TOKEN_PREFIX):].strip()
    else:
        return False
    return bool(expected) and hmac.compare_digest(value, expected)


def _fetch_dns_txt_dnspython(fqdn: str, timeout: float) -> list[str] | None:
    try:
        import dns.resolver  # type: ignore[import-not-found]
    except ImportError:
        return None
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        answers = resolver.resolve(fqdn, "TXT")
        records = []
        for rdata in answers:
            records.append(b"".join(rdata.strings).decode("utf-8", errors="replace"))
        return records
    except Exception:
        return []


def _fetch_dns_txt_doh(fqdn: str, timeout: float, client: httpx.Client | None = None) -> list[str]:
    owns_client = client is None
    http = client or httpx.Client(timeout=timeout)
    try:
        for endpoint in DOH_ENDPOINTS:
            try:
                resp = http.get(
                    endpoint,
                    params={"name": fqdn, "type": "TXT"},
                    headers={"Accept": "application/dns-json"},
                    timeout=timeout,
                )
                if resp.status_code != 200:
                    continue
                data = resp.json()
                answers = data.get("Answer") or []
                return [str(a.get("data", "")) for a in answers if a.get("type") == 16 and a.get("data")]
            except Exception:
                continue
        return []
    finally:
        if owns_client:
            http.close()


def check_dns_txt(
    host: str,
    expected_token: str,
    timeout: float = 5.0,
    txt_fetcher: Callable[[str], list[str]] | None = None,
) -> tuple[bool, str]:
    """Check _mantis-verify.<host> (then apex <host>) TXT records for mantis-verify=<token>."""
    token = normalize_token(expected_token)
    if not host or not token:
        return False, "Missing hostname or verification token."
    try:
        ipaddress.ip_address(host)
        return False, "DNS TXT verification is not applicable to raw IP addresses."
    except ValueError:
        pass

    candidates = [f"{DNS_LABEL}.{host}", host]
    for fqdn in candidates:
        if txt_fetcher is not None:
            records = txt_fetcher(fqdn)
        else:
            records = _fetch_dns_txt_dnspython(fqdn, timeout)
            if records is None:
                records = _fetch_dns_txt_doh(fqdn, timeout)
        for rec in records:
            if _matches_token(rec, token):
                return True, f"Verified TXT record at {fqdn}."
    return False, f"No matching '{TOKEN_PREFIX}<token>' TXT record found at {candidates[0]} or {host}."


def check_well_known(
    target: str,
    expected_token: str,
    timeout: float = 5.0,
    http_client: httpx.Client | None = None,
) -> tuple[bool, str]:
    """Check <scheme>://<host>/.well-known/mantis-verify.txt without following redirects."""
    token = normalize_token(expected_token)
    host = normalize_host(target)
    if not host or not token:
        return False, "Missing hostname or verification token."

    parsed = urlparse(target.strip() if "://" in target.strip() else f"https://{target.strip()}")
    scheme = parsed.scheme.lower() if parsed.scheme.lower() in {"http", "https"} else "https"
    netloc = parsed.netloc or host
    url = f"{scheme}://{netloc}{WELL_KNOWN_PATH}"

    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=timeout, follow_redirects=False)
    try:
        resp = client.get(url, follow_redirects=False, timeout=timeout)
        if 300 <= resp.status_code < 400:
            return False, f"{url} returned a redirect ({resp.status_code}); redirects are not followed during ownership verification."
        if resp.status_code != 200:
            return False, f"{url} returned HTTP {resp.status_code}."
        for line in resp.text.splitlines():
            if _matches_token(line, token):
                return True, f"Verified ownership token at {url}."
        return False, f"{url} did not contain the expected '{TOKEN_PREFIX}<token>' value."
    except Exception as exc:
        return False, f"Could not fetch {url}: {exc}"
    finally:
        if owns_client:
            client.close()


def verify_domain_ownership(
    target: str,
    expected_token: str | None = None,
    method: str = "auto",
    timeout: float = 5.0,
    txt_fetcher: Callable[[str], list[str]] | None = None,
    http_client: httpx.Client | None = None,
) -> VerificationResult:
    """Verify domain ownership using DNS TXT and/or /.well-known/mantis-verify.txt."""
    host = normalize_host(target)
    token = expected_token_for_host(host, explicit_token=expected_token)
    hint = token_hint(token)
    selected = method.lower().strip()
    if selected not in {"auto", "dns", "http"}:
        raise ValueError(f"Unsupported verification method: {method}")

    details: list[str] = []
    if selected in {"auto", "dns"}:
        ok, msg = check_dns_txt(host, token, timeout=timeout, txt_fetcher=txt_fetcher)
        if ok:
            return VerificationResult(verified=True, method="dns_txt", host=host, token_hint=hint, detail=msg)
        details.append(f"DNS: {msg}")

    if selected in {"auto", "http"}:
        ok, msg = check_well_known(target, token, timeout=timeout, http_client=http_client)
        if ok:
            return VerificationResult(verified=True, method="http_well_known", host=host, token_hint=hint, detail=msg)
        details.append(f"HTTP: {msg}")

    return VerificationResult(verified=False, method=None, host=host, token_hint=hint, detail=" ".join(details))


def verification_instructions(target: str, token: str) -> str:
    """Return copy-pasteable DNS TXT and HTTP well-known setup instructions."""
    host = normalize_host(target)
    record_value = format_txt_value(token)
    scheme = target_scheme(target)
    return "\n".join([
        f"Domain verification token for {host}: {record_value}",
        "",
        "Option 1 — DNS TXT record (recommended):",
        f"  Host:  {DNS_LABEL}.{host}",
        "  Type:  TXT",
        f"  Value: {record_value}",
        "",
        "Option 2 — HTTP well-known file:",
        f"  URL:   {scheme}://{host}{WELL_KNOWN_PATH}",
        f"  Body:  {record_value}",
        "",
        "Then verify and scan with:",
        f"  mantis verify {target} --check",
        f"  mantis scan {target} --require-verification",
    ])


def load_allowlist(allowlist_file: Path | None = None) -> list[str]:
    """Load allowlisted hosts and GitHub repos/orgs from env var and optional file."""
    entries: list[str] = []
    env_raw = os.environ.get("MANTIS_ALLOWLIST", "")
    for item in env_raw.split(","):
        cleaned = item.strip().lower()
        if cleaned and not cleaned.startswith("#"):
            entries.append(cleaned)

    path = allowlist_file or Path(os.environ.get("MANTIS_ALLOWLIST_FILE", str(DEFAULT_ALLOWLIST_FILE)))
    if path.exists() and path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            cleaned = line.strip().lower()
            if cleaned and not cleaned.startswith("#"):
                entries.append(cleaned)
    return entries


def is_allowlisted_host(hostname: str | None, entries: list[str]) -> bool:
    """Return True if hostname matches an exact host or *.domain wildcard entry."""
    if not hostname or not entries:
        return False
    host = hostname.strip().lower().rstrip(".")
    for raw in entries:
        entry = raw.strip().lower().rstrip(".")
        if not entry or entry.startswith("github:"):
            continue
        if "://" in entry:
            entry = normalize_host(entry)
        if entry.startswith("*."):
            suffix = entry[1:]  # ".example.com"
            if host.endswith(suffix) and len(host) > len(suffix):
                return True
        elif host == entry:
            return True
    return False


def is_allowlisted_repo(target: str, entries: list[str]) -> bool:
    """Return True if a GitHub repository matches an allowlisted org or org/repo entry."""
    if not entries:
        return False
    raw_target = target.strip().lower()
    m = re.match(r"^https?://github\.com/([^/]+)/([^/\s]+?)(?:\.git)?/?$", raw_target)
    if not m:
        m = re.match(r"^git@github\.com:([^/]+)/([^/\s]+?)(?:\.git)?$", raw_target)
    if not m:
        return False
    owner, repo = m.group(1), m.group(2)
    full = f"{owner}/{repo}"
    for entry in entries:
        cleaned = entry.strip().lower().rstrip("/")
        if cleaned.startswith("github:"):
            spec = cleaned[len("github:"):].strip("/")
            if spec == owner or spec == full:
                return True
        elif cleaned.startswith(("http://github.com/", "https://github.com/", "git@github.com:")):
            em = re.match(r"^(?:https?://|git@)github\.com[/:]([^/]+)(?:/([^/\s]+?)(?:\.git)?)?$", cleaned)
            if em:
                e_owner = em.group(1)
                e_repo = em.group(2)
                if e_repo is None and e_owner == owner:
                    return True
                if e_repo is not None and f"{e_owner}/{e_repo}" == full:
                    return True
    return False
