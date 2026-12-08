"""Human-readable explanations of why a URL looks risky.

The ML model gives a probability; these rules turn the raw features into
reasons a non-technical user can understand ("the host is an IP address").
"""

from __future__ import annotations

from .features import extract_features, parse

# (feature, test, severity, message)
_RULES = [
    ("has_ip_host", lambda v: v == 1, "high", "Uses a raw IP address instead of a domain name"),
    ("has_at_symbol", lambda v: v == 1, "high", "Contains '@', which can hide the real destination"),
    ("brand_not_in_domain", lambda v: v == 1, "high", "Mentions a well-known brand that isn't the actual domain"),
    ("has_punycode", lambda v: v == 1, "high", "Uses punycode (xn--), often used for look-alike domains"),
    ("is_shortener", lambda v: v == 1, "medium", "Uses a URL shortener that hides the final destination"),
    ("suspicious_tld", lambda v: v == 1, "medium", "Uses a top-level domain commonly abused for phishing"),
    ("has_port", lambda v: v == 1, "medium", "Specifies a non-standard port"),
    ("has_double_slash_redirect", lambda v: v == 1, "medium", "Contains '//' in the path, a redirect trick"),
    ("suspicious_word_count", lambda v: v >= 2, "medium", "Contains several credential-related words (login, verify, account...)"),
    ("num_subdomains", lambda v: v >= 3, "medium", "Has an unusually deep chain of subdomains"),
    ("hyphen_in_domain", lambda v: v == 1, "low", "Domain name contains hyphens"),
    ("url_length", lambda v: v > 75, "low", "URL is unusually long"),
    ("uses_https", lambda v: v == 0, "low", "Does not use HTTPS"),
    ("host_entropy", lambda v: v > 3.9, "low", "Host name looks randomly generated"),
]

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def explain(url: str) -> list[dict[str, str]]:
    feats = extract_features(url)
    reasons = [
        {"feature": name, "severity": sev, "message": msg}
        for name, test, sev, msg in _RULES
        if test(feats[name])
    ]
    reasons.sort(key=lambda r: SEVERITY_ORDER[r["severity"]])
    return reasons


def summary(url: str) -> dict[str, str]:
    p = parse(url)
    return {
        "normalised_url": p.raw,
        "scheme": p.scheme,
        "host": p.host,
        "registered_domain": p.registered_domain,
        "subdomain": p.subdomain,
        "tld": p.tld,
    }
