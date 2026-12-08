"""Synthetic demo dataset generator and CSV loader.

The generated data lets the project run end-to-end straight after cloning.
It imitates real-world phishing patterns (brand look-alikes, IP hosts,
abused TLDs, credential keywords) and real legitimate URL shapes, with
deliberate overlap so the task isn't trivially easy.

For real-world results, train on a public dataset instead - see README.
"""

from __future__ import annotations

import csv
import random
from pathlib import Path

LEGIT_DOMAINS = [
    "google.com", "youtube.com", "wikipedia.org", "github.com", "bbc.co.uk",
    "amazon.co.uk", "amazon.com", "microsoft.com", "apple.com", "paypal.com",
    "netflix.com", "linkedin.com", "stackoverflow.com", "reddit.com",
    "theguardian.com", "gov.uk", "nhs.uk", "canterbury.ac.uk", "python.org",
    "spotify.com", "ebay.co.uk", "tesco.com", "argos.co.uk", "barclays.co.uk",
    "hsbc.co.uk", "monzo.com", "royalmail.com", "dropbox.com", "medium.com",
    "nytimes.com", "imdb.com", "kaggle.com", "coursera.org", "w3schools.com",
    "mozilla.org", "cloudflare.com", "docker.com", "openai.com", "anthropic.com",
    "skysports.com", "rightmove.co.uk", "trainline.com", "booking.com",
    "zoopla.co.uk", "sainsburys.co.uk", "johnlewis.com", "currys.co.uk",
    "marks-and-spencer.com", "national-rail.co.uk", "co-operative.coop",
]

LEGIT_PATHS = [
    "", "/", "/about", "/news", "/search?q={word}", "/products/{word}",
    "/en-gb/help", "/blog/{word}-{word}", "/wiki/{Word}", "/{word}/{word}",
    "/account/settings", "/signin", "/login", "/docs/{word}/getting-started",
    "/watch?v={id}", "/r/{word}/comments/{id}/{word}_{word}",
    "/questions/{num}/{word}-{word}-{word}", "/sport/football/{num}",
    "/shop/{word}?ref={id}&page={n}", "/careers", "/contact-us",
    "/{Word}{Word}", "/{Word}{Word}/{word}-{word}", "/@{word}{n}", "/user/{Word}{num}",
]

PHISH_TLDS = ["xyz", "top", "tk", "ml", "ga", "cf", "click", "info", "online", "site", "live", "icu", "buzz", "com", "net", "co"]
BRANDS = ["paypal", "apple", "microsoft", "office365", "amazon", "netflix", "hmrc",
          "barclays", "hsbc", "lloyds", "natwest", "royalmail", "dhl", "monzo", "coinbase", "steam"]
LURES = ["login", "verify", "secure", "account", "update", "confirm", "signin",
         "billing", "unlock", "support", "recover", "payment", "wallet", "auth"]
WORDS = ["home", "data", "cloud", "store", "music", "travel", "learn", "code", "games",
         "python", "security", "network", "football", "recipes", "weather", "kent",
         "student", "events", "deals", "offers", "help", "service", "online", "portal"]
SHORTENERS = ["bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "rb.gy", "t.co"]


def _rid(rng: random.Random, n: int = 8) -> str:
    return "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(n))


def _fill(template: str, rng: random.Random) -> str:
    out = template
    while "{" in out:
        out = (out.replace("{word}", rng.choice(WORDS), 1)
                  .replace("{Word}", rng.choice(WORDS).title(), 1)
                  .replace("{id}", _rid(rng, rng.randint(6, 11)), 1)
                  .replace("{num}", str(rng.randint(1000, 99999999)), 1)
                  .replace("{n}", str(rng.randint(1, 30)), 1))
    return out


def legit_url(rng: random.Random) -> str:
    domain = rng.choice(LEGIT_DOMAINS)
    sub = rng.choices(["www.", "", "m.", "docs.", "support.", "mail.", "en."], [50, 25, 5, 5, 5, 5, 5])[0]
    scheme = "https" if rng.random() < 0.93 else "http"
    return f"{scheme}://{sub}{domain}{_fill(rng.choice(LEGIT_PATHS), rng)}"


def phish_url(rng: random.Random) -> str:
    brand = rng.choice(BRANDS)
    lure = rng.choice(LURES)
    tld = rng.choice(PHISH_TLDS)
    scheme = "https" if rng.random() < 0.45 else "http"
    style = rng.randint(1, 9)

    if style == 1:   # brand in subdomain of an unrelated domain
        host = f"{brand}.{lure}.{_rid(rng, 6)}-{rng.choice(WORDS)}.{tld}"
        path = f"/{lure}/index.php?id={_rid(rng, 12)}"
    elif style == 2:  # raw IP host
        host = ".".join(str(rng.randint(1, 254)) for _ in range(4))
        path = f"/{brand}/{lure}.html"
        if rng.random() < 0.4:
            host += f":{rng.choice([8080, 8443, 8000, 2096])}"
    elif style == 3:  # hyphenated look-alike
        host = f"www.{brand}-{lure}-{rng.choice(['uk', 'service', 'team', 'online', 'help'])}.{tld}"
        path = f"/{rng.choice(['wp-content', 'includes', 'secure'])}/{lure}.php"
    elif style == 4:  # @ symbol trick
        host = f"{brand}.com@{_rid(rng, 7)}.{tld}"
        path = f"/{lure}"
    elif style == 5:  # shortener
        host = rng.choice(SHORTENERS)
        path = "/" + _rid(rng, rng.randint(5, 8))
    elif style == 6:  # long random host with lures in path
        host = f"{_rid(rng, rng.randint(12, 20))}.{tld}"
        path = f"/{brand}/{lure}/{rng.choice(LURES)}?session={_rid(rng, 24)}&{lure}=true"
    elif style == 7:  # punycode / typo-squat
        typo = brand.replace("a", "4", 1) if "a" in brand else brand + "s"
        host = rng.choice([f"xn--{typo}-{_rid(rng, 4)}.com", f"{typo}.{tld}", f"{brand}{rng.randint(1, 99)}.{tld}"])
        path = f"/{lure}"
    elif style == 8:  # redirect trick
        host = f"{rng.choice(WORDS)}{rng.choice(WORDS)}.{tld}"
        path = f"//{brand}.com/{lure}?redirect=https://{_rid(rng, 6)}.{tld}"
    else:             # hard case: clean-looking but brand + lure on cheap domain
        host = f"{rng.choice(['secure', 'my', 'online', 'help'])}{brand}.com"
        path = f"/{lure}"

    return f"{scheme}://{host}{path}"


def generate(n: int = 4000, seed: int = 42, phish_ratio: float = 0.5) -> list[tuple[str, int]]:
    """Return a shuffled list of (url, label) pairs. Label 1 = phishing."""
    rng = random.Random(seed)
    n_phish = int(n * phish_ratio)
    rows = [(phish_url(rng), 1) for _ in range(n_phish)]
    rows += [(legit_url(rng), 0) for _ in range(n - n_phish)]
    rng.shuffle(rows)
    return rows


def save_csv(rows: list[tuple[str, int]], path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label"])
        writer.writerows(rows)
    return path


def load_csv(path: str | Path, url_col: str = "url", label_col: str = "label") -> tuple[list[str], list[int]]:
    """Load a CSV of URLs and labels.

    Labels may be 0/1 or text such as ``phishing``/``bad``/``malicious`` (1)
    and ``benign``/``good``/``legitimate`` (0), so common public datasets
    work without pre-processing.
    """
    positive = {"1", "phishing", "bad", "malicious", "defacement", "malware", "phish"}
    negative = {"0", "benign", "good", "legitimate", "safe"}
    urls, labels = [], []
    with Path(path).open(newline="", encoding="utf-8", errors="ignore") as f:
        for row in csv.DictReader(f):
            raw_label = str(row[label_col]).strip().lower()
            if raw_label in positive:
                labels.append(1)
            elif raw_label in negative:
                labels.append(0)
            else:
                continue
            urls.append(row[url_col])
    return urls, labels


if __name__ == "__main__":
    out = save_csv(generate(), Path(__file__).resolve().parent.parent / "data" / "sample_urls.csv")
    print(f"Wrote {out}")
