import pytest

from phishguard.features import FEATURE_NAMES, extract_features, parse, shannon_entropy, to_vector


def test_vector_matches_feature_names():
    assert len(to_vector("https://example.com")) == len(FEATURE_NAMES)


def test_scheme_added_when_missing():
    assert parse("example.com/path").scheme == "http"


@pytest.mark.parametrize(
    "url, domain, sub, tld",
    [
        ("https://www.bbc.co.uk/news", "bbc.co.uk", "www", "co.uk"),
        ("https://mail.google.com", "google.com", "mail", "com"),
        ("http://a.b.c.example.xyz", "example.xyz", "a.b.c", "xyz"),
    ],
)
def test_domain_splitting(url, domain, sub, tld):
    p = parse(url)
    assert (p.registered_domain, p.subdomain, p.tld) == (domain, sub, tld)


def test_ip_host_detected():
    assert extract_features("http://192.168.0.1/login")["has_ip_host"] == 1
    assert extract_features("https://github.com")["has_ip_host"] == 0


def test_at_symbol_and_port():
    f = extract_features("http://paypal.com@evil.xyz:8080/login")
    assert f["has_at_symbol"] == 1
    assert f["has_port"] == 1
    assert f["suspicious_tld"] == 1


def test_brand_not_in_domain():
    assert extract_features("http://paypal.verify-account.top/")["brand_not_in_domain"] == 1
    assert extract_features("https://www.paypal.com/signin")["brand_not_in_domain"] == 0


def test_shortener_and_punycode():
    assert extract_features("https://bit.ly/3xYz")["is_shortener"] == 1
    assert extract_features("http://xn--pple-43d.com")["has_punycode"] == 1


def test_https_flag():
    assert extract_features("https://example.com")["uses_https"] == 1
    assert extract_features("http://example.com")["uses_https"] == 0


def test_entropy_bounds():
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == pytest.approx(2.0)


def test_malformed_input_does_not_crash():
    for url in ["", "://", "http://[::1", "http://exa mple.com", "javascript:alert(1)", "a" * 3000]:
        assert len(to_vector(url)) == len(FEATURE_NAMES)
