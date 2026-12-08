"""Lexical feature extraction for URLs.

Every feature is computed from the URL string alone - no DNS lookups or
HTTP requests - so analysing a URL never touches the (possibly malicious)
site and works offline.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import urlsplit

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click",
    "country", "kim", "loan", "men", "review", "rest", "support", "buzz",
    "fit", "cam", "icu", "monster", "live", "info", "online", "site",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy",
}

SUSPICIOUS_WORDS = (
    "login", "log-in", "signin", "sign-in", "verify", "verification",
    "account", "update", "secure", "security", "banking", "confirm",
    "password", "credential", "wallet", "suspend", "unlock", "billing",
    "invoice", "payment", "webscr", "authenticate", "recover",
)

TARGETED_BRANDS = (
    "paypal", "apple", "microsoft", "office365", "outlook", "google", "amazon",
    "netflix", "facebook", "instagram", "whatsapp", "barclays", "hsbc",
    "lloyds", "natwest", "santander", "monzo", "royalmail", "dhl", "hmrc",
    "ebay", "coinbase", "binance", "steam", "linkedin", "dropbox",
)

# Ordered list - the model relies on this order, so only append to it.
FEATURE_NAMES = [
    "url_length",
    "host_length",
    "path_length",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "digit_ratio",
    "num_special_chars",
    "num_subdomains",
    "path_depth",
    "num_query_params",
    "has_at_symbol",
    "has_ip_host",
    "uses_https",
    "has_port",
    "has_double_slash_redirect",
    "is_shortener",
    "suspicious_tld",
    "has_punycode",
    "suspicious_word_count",
    "brand_not_in_domain",
    "host_entropy",
    "url_entropy",
    "hyphen_in_domain",
    "longest_token_length",
]


@dataclass(frozen=True)
class ParsedURL:
    raw: str
    scheme: str
    host: str
    port: int | None
    path: str
    query: str
    registered_domain: str
    subdomain: str
    tld: str


def normalise(url: str) -> str:
    """Strip whitespace and add a scheme if one is missing so urlsplit works."""
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def _split_host(host: str) -> tuple[str, str, str]:
    """Return (subdomain, registered_domain, tld) using a simple heuristic.

    Handles common two-part public suffixes such as ``co.uk`` without the
    need for an external public-suffix list.
    """
    if not host or _is_ip(host):
        return "", host, ""
    parts = host.split(".")
    if len(parts) == 1:
        return "", host, ""
    two_part_suffixes = {"co.uk", "ac.uk", "gov.uk", "org.uk", "com.au", "co.in", "co.jp", "com.br"}
    if len(parts) >= 3 and ".".join(parts[-2:]) in two_part_suffixes:
        tld = ".".join(parts[-2:])
        registered = ".".join(parts[-3:])
        sub = ".".join(parts[:-3])
    else:
        tld = parts[-1]
        registered = ".".join(parts[-2:])
        sub = ".".join(parts[:-2])
    return sub, registered, tld


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        pass
    # Hex / decimal encoded IPs such as 0x7f000001 or 3232235777
    return bool(re.fullmatch(r"0x[0-9a-fA-F]{8}|\d{8,10}", host))


def parse(url: str) -> ParsedURL:
    raw = normalise(url)
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower()
    except ValueError:
        # Malformed input such as an unclosed IPv6 bracket - strip the
        # brackets and parse again rather than crashing.
        raw = raw.replace("[", "").replace("]", "")
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    sub, registered, tld = _split_host(host)
    return ParsedURL(
        raw=raw,
        scheme=parts.scheme.lower(),
        host=host,
        port=port,
        path=parts.path,
        query=parts.query,
        registered_domain=registered,
        subdomain=sub,
        tld=tld,
    )


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def extract_features(url: str) -> dict[str, float]:
    """Return a dict of numeric features for a single URL."""
    p = parse(url)
    raw = p.raw
    # Strip the scheme so "http(s)://" doesn't skew character counts.
    body = raw.split("://", 1)[1] if "://" in raw else raw
    lower = body.lower()

    digits = sum(ch.isdigit() for ch in body)
    specials = sum(ch in "@~%=&!*$+_;" for ch in body)
    domain_label = p.registered_domain.split(".")[0] if p.registered_domain else ""

    brand_elsewhere = any(
        brand in lower and brand not in domain_label for brand in TARGETED_BRANDS
    )
    tokens = re.split(r"[./?=&_\-:]+", body)

    features = {
        "url_length": len(body),
        "host_length": len(p.host),
        "path_length": len(p.path),
        "num_dots": body.count("."),
        "num_hyphens": body.count("-"),
        "num_digits": digits,
        "digit_ratio": round(digits / len(body), 4) if body else 0.0,
        "num_special_chars": specials,
        "num_subdomains": len([s for s in p.subdomain.split(".") if s and s != "www"]),
        "path_depth": len([s for s in p.path.split("/") if s]),
        "num_query_params": len([q for q in p.query.split("&") if q]),
        "has_at_symbol": int("@" in body),
        "has_ip_host": int(_is_ip(p.host)),
        "uses_https": int(p.scheme == "https"),
        "has_port": int(p.port is not None and p.port not in (80, 443)),
        "has_double_slash_redirect": int("//" in body),
        "is_shortener": int(p.registered_domain in URL_SHORTENERS or p.host in URL_SHORTENERS),
        "suspicious_tld": int(p.tld in SUSPICIOUS_TLDS),
        "has_punycode": int("xn--" in p.host),
        "suspicious_word_count": sum(word in lower for word in SUSPICIOUS_WORDS),
        "brand_not_in_domain": int(brand_elsewhere),
        "host_entropy": round(shannon_entropy(p.host), 4),
        "url_entropy": round(shannon_entropy(body), 4),
        "hyphen_in_domain": int("-" in domain_label),
        "longest_token_length": max((len(t) for t in tokens), default=0),
    }
    return features


def to_vector(url: str) -> list[float]:
    feats = extract_features(url)
    return [float(feats[name]) for name in FEATURE_NAMES]
